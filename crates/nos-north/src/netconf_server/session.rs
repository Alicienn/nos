//! Session SSH et trames NETCONF du serveur (contrat de WP402, J4) : serveur SSH partagé avec la CLI,
//! `hello`, trames 1.0 (`]]>]]>`) et 1.1 (morceaux, RFC 6242 §4).
//!
//! # Cycle de vie d'une session NETCONF
//!
//! 1. **Connexion** : le client ouvre le port 830 (`PORT_NETCONF`). Sont comptées, **avant**
//!    l'authentification, les connexions non authentifiées (`max_unauthenticated_connections`) et les
//!    connexions par adresse (`max_connections_per_address`) ; la poignée de main SSH a un délai
//!    (`handshake_timeout`). Au-delà, la connexion est coupée (jamais de plantage).
//! 2. **Authentification** (`RFC6242-6-MUST-2`) : SSH demande le mot de passe ou la clé publique,
//!    vérifiés par l'[`Authenticator`] unique, avec au plus `max_authentication_attempts` essais.
//!    Rien n'est échangé avant la réussite. Le mode `kex-strict` d'OpenSSH est exigé (contre
//!    l'attaque Terrapin). Une fois authentifiée, la connexion devient une **session** : le
//!    [`SessionRegistry`] lui attribue un `session-id` unique et refuse au-delà de `sessions_max`
//!    (compté **après** l'authentification, pour qu'un client non authentifié ne vide pas les places).
//! 3. **Sous-système** : le client demande `netconf` ; **sur le port NETCONF seul le sous-système
//!    `netconf` est accepté** : `shell`, `exec`, `pty-req`, transferts de ports, agent sont refusés,
//!    avec un message écrit sur le canal avant la fermeture. Le serveur envoie son `hello`
//!    ([`build_server_hello`]) avec `base:1.1` et `session-id` (`RFC6241-8.1-MUST-6`).
//! 4. **`hello` du client**, reçu avant `hello_timeout` : lu par [`parse_hello`] ;
//!    [`negotiated_version`] choisit `1.1` si les deux côtés l'annoncent, sinon `1.0`. Pas de `rpc`
//!    avant le `hello`.
//! 5. **Requêtes** : le [`FrameReader`] découpe l'entrée en messages ; chaque `<rpc>` va au
//!    [`RpcProcessing`] avec l'[`InfoSession`] ; le registre compte les `rpc` ; la réponse est écrite
//!    par [`write_frame`] (au plus `max_response_size`). Un message plus grand que
//!    `message_max_size`, ou une trame mal formée, ferme la session après un `rpc-error`.
//! 6. **Fermeture** (`close-session`, `kill-session` par le signal du registre, coupure, inactivité) :
//!    `RpcProcessing::session_closed` appelle `Core::session_terminated` (verrous libérés, commit
//!    confirmé sans `persist` annulé), puis `SessionRegistry::close` retire la session du compte et
//!    de la liste du monitoring (`RFC6241-2.1-MUST-2`).
//!
//! # Sur le port de la CLI
//!
//! Même serveur, autre configuration : seuls `pty-req` (type de terminal, colonnes, lignes),
//! `window-change` et `shell` sont acceptés ; le sous-système `netconf` et `exec` sont refusés. Les
//! octets du terminal vont à une [`SessionBytes`] créée par la [`CliSessionFactory`].
//!
//! Le lecteur de trames est écrit ici, pas repris de `nos-connect` (le sens est inversé : le serveur
//! lit des `rpc`).
//!
//! Corps : WP415 (lecteur, `hello`, trames) et WP416 (serveur SSH).
//!
//! ```
//! use nos_north::netconf_server::session::{write_frame, VersionBase};
//!
//! assert_eq!(write_frame(VersionBase::V1_0, b"<ok/>"), b"<ok/>]]>]]>".to_vec());
//! ```

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, UNIX_EPOCH};

use quick_xml::{Reader, events::Event};
use russh::server::{Auth, Msg, Server as _, Session as SessionSsh};
use russh::{Channel, ChannelId};

pub use crate::tls::InfoSession;

use crate::errors::{NorthError, ErrorLabel, ErrorType};
use crate::tls::{Authenticator, Identity, ListenerLimits, Listener, SessionRegistry};

const HELLO_SIZE_MAX: usize = 64 * 1024;

fn xml_error(label: ErrorLabel, message: &str) -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Rpc,
        label,
        path: None,
        message: message.to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RpcResponseResult {
    Response,
    RpcError,
    Invalid,
}

fn rpc_response_result(bytes: &[u8]) -> RpcResponseResult {
    if parse_document(bytes, "rpc-reply").is_err() {
        return RpcResponseResult::Invalid;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return RpcResponseResult::Invalid;
    };
    let mut reader = Reader::from_str(text);
    loop {
        match reader.read_event() {
            Ok(Event::Start(e) | Event::Empty(e)) if e.local_name().as_ref() == "rpc-error" => {
                return RpcResponseResult::RpcError;
            }
            Ok(Event::Eof) | Err(_) => return RpcResponseResult::Response,
            _ => {}
        }
    }
}

fn response_contains_rpc_error(bytes: &[u8]) -> bool {
    rpc_response_result(bytes) == RpcResponseResult::RpcError
}

fn find_hello_end(buffer: &[u8], position: &mut usize) -> Option<usize> {
    let start = position.saturating_sub(5);
    let end = buffer
        .get(start..)?
        .windows(6)
        .position(|window| window == b"]]>]]>")
        .map(|relative| start + relative);
    if end.is_none() {
        *position = buffer.len();
    }
    end
}

fn authorized_response_size(size: usize, maximum: usize) -> bool {
    size <= maximum
}

fn authorized_hello_size(present: usize, to_add: usize) -> bool {
    to_add <= HELLO_SIZE_MAX.saturating_sub(present)
}

fn truncate_message_id(message_id: &str) -> &str {
    let end = message_id
        .char_indices()
        .take_while(|(position, _)| *position < 256)
        .last()
        .map_or(0, |(position, character)| position + character.len_utf8());
    &message_id[..end]
}

fn must_process_rpc(has_pending_data: bool) -> bool {
    !has_pending_data
}

fn must_close_after_error(label: ErrorLabel) -> bool {
    label != ErrorLabel::MissingAttribute
}

fn rpc_version_label(label: ErrorLabel, version: VersionBase) -> ErrorLabel {
    if version == VersionBase::V1_0 && label == ErrorLabel::MalformedMessage {
        ErrorLabel::OperationFailed
    } else {
        label
    }
}

fn new_activity(changes: &mut tokio::sync::watch::Receiver<()>) -> bool {
    if changes.has_changed().is_ok_and(|changed| changed) {
        let _ = changes.borrow_and_update();
        true
    } else {
        false
    }
}

fn deadline_handshake(
    start: tokio::time::Instant,
    timeout: Duration,
) -> Option<tokio::time::Instant> {
    start.checked_add(timeout)
}

fn inactivity_timeout_russh(netconf: bool, limits: &ListenerLimits) -> Option<Duration> {
    if netconf {
        limits.inactivity_netconf
    } else {
        limits.inactivity_cli
    }
}

fn normalize_address(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(ip) => {
            if let Some(ipv4) = ip.to_ipv4_mapped() {
                IpAddr::V4(ipv4)
            } else {
                let bytes = ip.octets();
                let mut path_prefix = [0u8; 16];
                path_prefix[..8].copy_from_slice(&bytes[..8]);
                IpAddr::V6(path_prefix.into())
            }
        }
        ipv4 => ipv4,
    }
}

fn root_netconf_namespace(e: &quick_xml::events::BytesStart<'_>) -> bool {
    let name = e.name();
    let path_prefix = name.as_ref().split_once(':').map(|(p, _)| p);
    let attribute_namespace = path_prefix
        .map(|p| format!("xmlns:{p}"))
        .unwrap_or_else(|| "xmlns".to_owned());
    e.attributes().flatten().any(|a| {
        a.key.as_ref() == attribute_namespace
            && a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .is_ok_and(|v| v == "urn:ietf:params:xml:ns:netconf:base:1.0")
    })
}

fn attributes_without_duplicate(e: &quick_xml::events::BytesStart<'_>) -> bool {
    let mut names = std::collections::HashSet::new();
    e.attributes().with_checks(true).all(|attribute| {
        attribute.is_ok_and(|attribute| names.insert(attribute.key.as_ref().to_owned()))
    })
}

fn escape_xml(text: &str) -> String {
    text
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn parse_document(bytes: &[u8], expected_root: &str) -> Result<(), NorthError> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        xml_error(
            ErrorLabel::MalformedMessage,
            "le message NETCONF n'est pas en UTF-8 valide",
        )
    })?;
    let mut reader = Reader::from_str(text);
    reader.config_mut().check_end_names = true;
    let mut stack: Vec<String> = Vec::new();
    let mut root_view = false;
    let mut root_closed = false;
    let mut root_valid_space = false;
    loop {
        match reader.read_event() {
            Ok(Event::DocType(_)) => {
                return Err(xml_error(
                    ErrorLabel::MalformedMessage,
                    "les déclarations DOCTYPE ne sont pas admises",
                ));
            }
            Ok(Event::Start(e)) => {
                if !attributes_without_duplicate(&e) {
                    return Err(xml_error(
                        ErrorLabel::MalformedMessage,
                        "attribut XML dupliqué ou invalide",
                    ));
                }
                if stack.is_empty() {
                    if root_view || root_closed {
                        return Err(xml_error(
                            ErrorLabel::MalformedMessage,
                            "le document XML contient plusieurs racines",
                        ));
                    }
                    if e.local_name().as_ref() != expected_root {
                        return Err(xml_error(
                            ErrorLabel::UnknownElement,
                            "élément racine NETCONF inattendu",
                        ));
                    }
                    root_valid_space = root_netconf_namespace(&e);
                    root_view = true;
                }
                if stack.len() >= 1024 {
                    return Err(xml_error(
                        ErrorLabel::MalformedMessage,
                        "profondeur XML supérieure à la limite",
                    ));
                }
                stack.push(e.name().as_ref().to_owned());
            }
            Ok(Event::Empty(e)) => {
                if !attributes_without_duplicate(&e) {
                    return Err(xml_error(
                        ErrorLabel::MalformedMessage,
                        "attribut XML dupliqué ou invalide",
                    ));
                }
                if stack.is_empty() {
                    if root_view || root_closed {
                        return Err(xml_error(
                            ErrorLabel::MalformedMessage,
                            "le document XML contient plusieurs racines",
                        ));
                    }
                    if e.local_name().as_ref() != expected_root {
                        return Err(xml_error(
                            ErrorLabel::UnknownElement,
                            "élément racine NETCONF inattendu",
                        ));
                    }
                    root_valid_space = root_netconf_namespace(&e);
                    root_view = true;
                    root_closed = true;
                }
            }
            Ok(Event::End(e)) => {
                if stack.pop().as_deref() != Some(e.name().as_ref()) {
                    return Err(xml_error(
                        ErrorLabel::MalformedMessage,
                        "balises XML incompatibles",
                    ));
                }
                if stack.is_empty() {
                    root_closed = true;
                }
            }
            Ok(Event::Text(e)) if stack.is_empty() => {
                if !e.as_ref().chars().all(char::is_whitespace) {
                    return Err(xml_error(
                        ErrorLabel::MalformedMessage,
                        "texte hors de la racine XML",
                    ));
                }
            }
            Ok(Event::CData(e)) if stack.is_empty() => {
                if !e.as_ref().chars().all(char::is_whitespace) {
                    return Err(xml_error(
                        ErrorLabel::MalformedMessage,
                        "texte hors de la racine XML",
                    ));
                }
            }
            Ok(Event::GeneralRef(reference)) => {
                if stack.is_empty()
                    || (reference.resolve_char_ref().ok().flatten().is_none()
                        && !matches!(reference.as_ref(), "amp" | "lt" | "gt" | "apos" | "quot"))
                {
                    return Err(xml_error(
                        ErrorLabel::MalformedMessage,
                        "référence XML hors racine ou entité interdite",
                    ));
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => {
                return Err(xml_error(
                    ErrorLabel::MalformedMessage,
                    "le message NETCONF contient un XML mal formé",
                ));
            }
            _ => {}
        }
    }
    if !root_view || !root_closed || !stack.is_empty() {
        return Err(xml_error(
            ErrorLabel::MalformedMessage,
            "le message NETCONF est incomplet",
        ));
    }
    if !root_valid_space {
        return Err(xml_error(
            ErrorLabel::UnknownNamespace,
            "espace de noms NETCONF absent ou incorrect",
        ));
    }
    Ok(())
}

/// Version du cadrage et du protocole de base négociée par le `hello`.
///
/// ```
/// use nos_north::netconf_server::session::VersionBase;
///
/// assert_ne!(VersionBase::V1_0, VersionBase::V1_1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionBase {
    /// `base:1.0` : fin de message `]]>]]>`.
    V1_0,
    /// `base:1.1` : morceaux `\n#<size>\n...\n##\n`.
    V1_1,
}

/// Un `hello` lu (celui du client).
///
/// ```
/// use nos_north::netconf_server::session::Hello;
///
/// let h = Hello { capabilities: vec!["urn:ietf:params:netconf:base:1.1".to_owned()], id_session: None };
/// assert!(h.announcement("urn:ietf:params:netconf:base:1.1"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// URI des capacités annoncées.
    pub capabilities: Vec<String>,
    /// `session-id` (présent dans le `hello` du serveur seulement).
    pub id_session: Option<u32>,
}

impl Hello {
    /// `true` si la capacité exacte est annoncée. Fonction écrite.
    ///
    /// ```
    /// use nos_north::netconf_server::session::Hello;
    ///
    /// let h = Hello { capabilities: Vec::new(), id_session: None };
    /// assert!(!h.announcement("urn:ietf:params:netconf:base:1.0"));
    /// ```
    pub fn announcement(&self, capability: &str) -> bool {
        self.capabilities.iter().any(|c| c == capability)
    }
}

/// Écrit le `hello` du serveur : espace de noms de base, `capabilities`, `session-id`
/// (`RFC6241-8.1-MUST-6`). Corps : WP415.
///
/// ```no_run
/// use nos_north::netconf_server::session::build_server_hello;
///
/// let xml = build_server_hello(&["urn:ietf:params:netconf:base:1.1".to_owned()], 7);
/// assert!(xml.contains("<session-id>7</session-id>"));
/// ```
pub fn build_server_hello(capabilities: &[String], id_session: u32) -> String {
    let mut xml =
        String::from("<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities>");
    for capability in capabilities {
        xml.push_str("<capability>");
        xml.push_str(&escape_xml(capability));
        xml.push_str("</capability>");
    }
    xml.push_str(&format!(
        "</capabilities><session-id>{id_session}</session-id></hello>"
    ));
    xml
}

/// Lit le `hello` du client. Refuse : XML mal formé, élément racine autre que `hello`, aucune
/// capacité `base:1.0` ni `base:1.1`, `session-id` présent (`malformed-message`). Corps : WP415.
///
/// # Erreurs
///
/// [`NorthError::Protocol`].
///
/// ```no_run
/// use nos_north::netconf_server::session::parse_hello;
///
/// # fn exemple(bytes: &[u8]) -> Result<(), nos_north::errors::NorthError> {
/// let h = parse_hello(bytes)?;
/// println!("{}", h.capabilities.len());
/// # Ok(()) }
/// ```
pub fn parse_hello(bytes: &[u8]) -> Result<Hello, NorthError> {
    parse_document(bytes, "hello")?;
    let text = std::str::from_utf8(bytes).map_err(|_| {
        xml_error(
            ErrorLabel::MalformedMessage,
            "le hello n'est pas en UTF-8 valide",
        )
    })?;
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);
    let mut depth = 0usize;
    let mut capabilities = Vec::new();
    let mut id_session = None;
    let mut id_session_seen = false;
    let mut in_capacity = false;
    let mut in_id = false;
    let mut value_capacity = String::new();
    let mut value_id = String::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                depth += 1;
                match e.local_name().as_ref() {
                    "capability" => {
                        in_capacity = true;
                        value_capacity.clear();
                    }
                    "session-id" => {
                        in_id = true;
                        id_session_seen = true;
                        value_id.clear();
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(e)) => {
                if in_capacity {
                    value_capacity.push_str(e.as_ref());
                }
                if in_id {
                    value_id.push_str(e.as_ref());
                }
            }
            Ok(Event::CData(e)) => {
                if in_capacity {
                    value_capacity.push_str(e.as_ref());
                }
                if in_id {
                    value_id.push_str(e.as_ref());
                }
            }
            Ok(Event::GeneralRef(reference)) => {
                let Some(value) = reference
                    .resolve_char_ref()
                    .ok()
                    .flatten()
                    .map(|c| c.to_string())
                    .or_else(|| match reference.as_ref() {
                        "amp" => Some("&".to_owned()),
                        "lt" => Some("<".to_owned()),
                        "gt" => Some(">".to_owned()),
                        "apos" => Some("'".to_owned()),
                        "quot" => Some("\"".to_owned()),
                        _ => None,
                    })
                else {
                    return Err(xml_error(
                        ErrorLabel::MalformedMessage,
                        "entité XML interdite",
                    ));
                };
                if in_capacity {
                    value_capacity.push_str(&value);
                }
                if in_id {
                    value_id.push_str(&value);
                }
            }
            Ok(Event::End(e)) => {
                match e.local_name().as_ref() {
                    "capability" => {
                        in_capacity = false;
                        capabilities.push(value_capacity.trim().to_owned());
                    }
                    "session-id" => {
                        in_id = false;
                        id_session = value_id.trim().parse::<u32>().ok();
                    }
                    _ => {}
                }
                depth = depth.saturating_sub(1);
            }
            Ok(Event::Eof) => break,
            Err(_) => {
                return Err(xml_error(
                    ErrorLabel::MalformedMessage,
                    "hello XML mal formé",
                ));
            }
            _ => {}
        }
    }
    if id_session_seen {
        return Err(xml_error(
            ErrorLabel::MalformedMessage,
            "un hello client ne doit pas contenir session-id",
        ));
    }
    if depth != 0 {
        return Err(xml_error(
            ErrorLabel::MalformedMessage,
            "hello XML incomplet",
        ));
    }
    if !capabilities
        .iter()
        .any(|c| c == "urn:ietf:params:netconf:base:1.0" || c == "urn:ietf:params:netconf:base:1.1")
    {
        return Err(xml_error(
            ErrorLabel::MalformedMessage,
            "le hello n'annonce aucune version de base NETCONF",
        ));
    }
    Ok(Hello {
        capabilities,
        id_session,
    })
}

/// Choisit la version : `1.1` si le client **et** le serveur l'annoncent, sinon `1.0`.
/// Corps : WP415.
///
/// ```no_run
/// use nos_north::netconf_server::session::{negotiated_version, Hello, VersionBase};
///
/// # fn exemple(client: &Hello) {
/// assert_eq!(negotiated_version(client, &["urn:ietf:params:netconf:base:1.1".to_owned()]), VersionBase::V1_0);
/// # }
/// ```
pub fn negotiated_version(client: &Hello, server: &[String]) -> VersionBase {
    let base11 = "urn:ietf:params:netconf:base:1.1";
    if client.announcement(base11) && server.iter().any(|c| c == base11) {
        VersionBase::V1_1
    } else {
        VersionBase::V1_0
    }
}

/// Lecteur de trames **pur** (aucun réseau) : reçoit des octets par paquets quelconques et rend les
/// messages complets. Sert aussi de cible de fuzzing (`fuzz_netconf_serveur`).
///
/// Règles : en `1.0`, le message finit à `]]>]]>` ; en `1.1`, suite de morceaux `\n#<size>\n<bytes>`
/// finie par `\n##\n` (taille 1 à 4 294 967 295, RFC 6242 §4.2). Taille d'un message (somme des
/// morceaux) au plus `max_size` : sinon `too-big`. Trame mal formée : `malformed-message`.
///
/// ```no_run
/// use nos_north::netconf_server::session::{FrameReader, VersionBase};
///
/// # fn exemple() -> Result<(), nos_north::errors::NorthError> {
/// let mut reader = FrameReader::new(VersionBase::V1_0, 1024);
/// let messages = reader.feed(b"<hello/>]]>]]>")?;
/// assert_eq!(messages.len(), 1);
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct FrameReader {
    version: VersionBase,
    max_size: usize,
    buffer: Vec<u8>,
    message: Vec<u8>,
    position: usize,
    expected_size: Option<usize>,
}

impl FrameReader {
    /// Lecteur vide pour `version`, qui refuse tout message plus grand que `max_size`.
    /// Fonction écrite.
    ///
    /// ```
    /// use nos_north::netconf_server::session::{FrameReader, VersionBase};
    ///
    /// let _ = FrameReader::new(VersionBase::V1_1, 16 * 1024 * 1024);
    /// ```
    pub fn new(version: VersionBase, max_size: usize) -> FrameReader {
        FrameReader {
            version,
            max_size,
            buffer: Vec::new(),
            message: Vec::new(),
            position: 0,
            expected_size: None,
        }
    }

    /// Passe à la version négociée (après le `hello`). Les octets déjà reçus sont conservés.
    /// Fonction écrite.
    ///
    /// ```
    /// use nos_north::netconf_server::session::{FrameReader, VersionBase};
    ///
    /// let mut l = FrameReader::new(VersionBase::V1_0, 1024);
    /// l.change_version(VersionBase::V1_1);
    /// ```
    pub fn change_version(&mut self, version: VersionBase) {
        self.version = version;
        self.position = 0;
    }

    /// Ajoute des octets reçus ; rend les messages complets (zéro, un ou plusieurs). Corps : WP415.
    ///
    /// # Erreurs
    ///
    /// [`NorthError::Protocol`] (`too-big`, `malformed-message`) : le lecteur est alors inutilisable
    /// et la session doit se fermer.
    ///
    /// ```no_run
    /// use nos_north::netconf_server::session::{FrameReader, VersionBase};
    ///
    /// # fn exemple() -> Result<(), nos_north::errors::NorthError> {
    /// let mut l = FrameReader::new(VersionBase::V1_1, 1024);
    /// let m = l.feed(b"\n#5\n<ok/>\n##\n")?;
    /// assert_eq!(m, vec![b"<ok/>".to_vec()]);
    /// # Ok(()) }
    /// ```
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, NorthError> {
        let step = self.max_size.saturating_add(32).clamp(1, 8192);
        let mut messages = Vec::new();
        for part in bytes.chunks(step) {
            messages.extend(self.feed_block(part)?);
        }
        Ok(messages)
    }

    fn feed_block(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, NorthError> {
        let bound_buffer = self.max_size.saturating_add(32);
        if bytes.len() > bound_buffer.saturating_sub(self.buffer.len()) {
            return Err(xml_error(
                ErrorLabel::TooBig,
                "le tampon de trames NETCONF dépasse sa limite",
            ));
        }
        self.buffer.extend_from_slice(bytes);
        let mut messages = Vec::new();
        let mut compaction = 0usize;
        match self.version {
            VersionBase::V1_0 => loop {
                let start = self.position;
                let Some(rel) = self
                    .buffer
                    .get(start..)
                    .and_then(|s| s.windows(6).position(|w| w == b"]]>]]>"))
                else {
                    self.position = self.buffer.len().saturating_sub(5);
                    if self.buffer.len().saturating_sub(compaction)
                        > self.max_size.saturating_add(5)
                    {
                        return Err(xml_error(
                            ErrorLabel::TooBig,
                            "message NETCONF supérieur à la taille autorisée",
                        ));
                    }
                    break;
                };
                let end = start + rel;
                if end.saturating_sub(compaction) > self.max_size {
                    return Err(xml_error(
                        ErrorLabel::TooBig,
                        "message NETCONF supérieur à la taille autorisée",
                    ));
                }
                let Some(message) = self.buffer.get(compaction..end) else {
                    return Err(xml_error(
                        ErrorLabel::MalformedMessage,
                        "positions incohérentes dans le cadrage NETCONF",
                    ));
                };
                messages.push(message.to_vec());
                self.position = end.saturating_add(6);
                compaction = self.position;
            },
            VersionBase::V1_1 => loop {
                if let Some(n) = self.expected_size {
                    let end = self.position.saturating_add(n);
                    if self.buffer.len() < end.saturating_add(1) {
                        break;
                    }
                    if self.buffer.get(end) != Some(&b'\n') {
                        return Err(xml_error(
                            ErrorLabel::MalformedMessage,
                            "terminaison de morceau NETCONF invalide",
                        ));
                    }
                    if self
                        .message
                        .len()
                        .checked_add(n)
                        .is_none_or(|total| total > self.max_size)
                    {
                        return Err(xml_error(
                            ErrorLabel::TooBig,
                            "message NETCONF supérieur à la taille autorisée",
                        ));
                    }
                    self.message
                        .extend_from_slice(&self.buffer[self.position..end]);
                    if self.buffer.get(end..end.saturating_add(4)) == Some(b"\n##\n") {
                        if self.message.is_empty() {
                            return Err(xml_error(
                                ErrorLabel::MalformedMessage,
                                "un message NETCONF vide n'est pas admis",
                            ));
                        }
                        messages.push(std::mem::take(&mut self.message));
                        self.position = end.saturating_add(4);
                    } else {
                        self.position = end;
                    }
                    compaction = self.position;
                    self.expected_size = None;
                    continue;
                }
                if self.buffer.len() < self.position.saturating_add(3) {
                    break;
                }
                if self.buffer.get(self.position..self.position + 2) != Some(b"\n#") {
                    return Err(xml_error(
                        ErrorLabel::MalformedMessage,
                        "en-tête de morceau NETCONF invalide",
                    ));
                }
                if self
                    .buffer
                    .get(self.position..self.position.saturating_add(4))
                    == Some(b"\n##\n")
                {
                    if self.message.is_empty() {
                        return Err(xml_error(
                            ErrorLabel::MalformedMessage,
                            "un message NETCONF vide n'est pas admis",
                        ));
                    }
                    messages.push(std::mem::take(&mut self.message));
                    self.position = self.position.saturating_add(4);
                    compaction = self.position;
                    continue;
                }
                let start_n = self.position + 2;
                let Some(rel_fin) = self.buffer[start_n..].iter().position(|b| *b == b'\n') else {
                    let partial = &self.buffer[start_n..];
                    if partial.len() > 10
                        || partial.iter().any(|b| !b.is_ascii_digit() && *b != b'#')
                        || partial.iter().filter(|b| **b == b'#').count() > 1
                    {
                        return Err(xml_error(
                            ErrorLabel::MalformedMessage,
                            "taille de morceau NETCONF invalide",
                        ));
                    }
                    break;
                };
                let n_end = start_n + rel_fin;
                let count = &self.buffer[start_n..n_end];
                if count == b"#" {
                    if self.message.is_empty() {
                        return Err(xml_error(
                            ErrorLabel::MalformedMessage,
                            "un message NETCONF vide n'est pas admis",
                        ));
                    }
                    messages.push(std::mem::take(&mut self.message));
                    self.position = n_end.saturating_add(1);
                    compaction = self.position;
                    continue;
                }
                if count.is_empty()
                    || count.len() > 10
                    || (count.len() > 1 && count[0] == b'0')
                    || !count.iter().all(u8::is_ascii_digit)
                {
                    return Err(xml_error(
                        ErrorLabel::MalformedMessage,
                        "taille de morceau NETCONF invalide",
                    ));
                }
                let n = std::str::from_utf8(count)
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|n| *n > 0 && *n <= u32::MAX as u64)
                    .ok_or_else(|| {
                        xml_error(
                            ErrorLabel::MalformedMessage,
                            "taille de morceau NETCONF hors limites",
                        )
                    })? as usize;
                if self
                    .message
                    .len()
                    .checked_add(n)
                    .is_none_or(|total| total > self.max_size)
                {
                    return Err(xml_error(
                        ErrorLabel::TooBig,
                        "message NETCONF supérieur à la taille autorisée",
                    ));
                }
                self.position = n_end + 1;
                self.expected_size = Some(n);
            },
        }
        if compaction > 0 {
            let position = compaction.min(self.buffer.len());
            self.buffer.drain(..position);
            self.position = self.position.saturating_sub(position);
        }
        Ok(messages)
    }
}

/// Enveloppe un message sortant : `1.0` ajoute `]]>]]>` ; `1.1` l'écrit en un seul morceau
/// `\n#<size>\n...\n##\n` (un message vide n'est pas permis en `1.1` : le résultat est alors
/// seulement `\n##\n`). Fonction écrite.
///
/// ```
/// use nos_north::netconf_server::session::{write_frame, VersionBase};
///
/// assert_eq!(write_frame(VersionBase::V1_1, b"<ok/>"), b"\n#5\n<ok/>\n##\n".to_vec());
/// ```
pub fn write_frame(version: VersionBase, message: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(message.len().saturating_add(16));
    match version {
        VersionBase::V1_0 => {
            output.extend_from_slice(message);
            output.extend_from_slice(b"]]>]]>");
        }
        VersionBase::V1_1 => {
            if !message.is_empty() {
                output.extend_from_slice(format!("\n#{}\n", message.len()).as_bytes());
                output.extend_from_slice(message);
            }
            output.extend_from_slice(b"\n##\n");
        }
    }
    output
}

/// Réponse à une `<rpc>`. Le `Debug` écrit la taille, jamais le XML (il peut contenir de la
/// configuration).
///
/// ```
/// use nos_north::netconf_server::session::RpcResponse;
///
/// let r = RpcResponse { xml: b"<rpc-reply/>".to_vec(), close_session: false };
/// assert!(!r.close_session);
/// assert!(!format!("{r:?}").contains("rpc-reply"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct RpcResponse {
    /// `<rpc-reply>` complet (ou `rpc-error`), sans cadrage.
    pub xml: Vec<u8>,
    /// `true` après `close-session` : la session se ferme une fois la réponse envoyée.
    pub close_session: bool,
}

impl std::fmt::Debug for RpcResponse {
    /// Taille du XML et drapeau de fermeture.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReponseRpc")
            .field("xml", &self.xml.len())
            .field("fermer_session", &self.close_session)
            .finish()
    }
}

/// Le futur d'un traitement de `<rpc>`.
pub type FutureRpc<'a> = Pin<Box<dyn Future<Output = RpcResponse> + Send + 'a>>;

/// Ce que le serveur SSH demande à la couche des opérations : traiter **une** `<rpc>` décodée.
/// Implémenté par `netconf_server::operations` ; `session.rs` se teste avec un faux.
///
/// ```no_run
/// use nos_north::netconf_server::session::{InfoSession, RpcProcessing};
///
/// # async fn exemple(t: &dyn RpcProcessing, info: &InfoSession) {
/// let r = t.process_rpc(b"<rpc message-id=\"1\"/>", info).await;
/// println!("{}", r.xml.len());
/// # }
/// ```
pub trait RpcProcessing: Send + Sync {
    /// Traite une `<rpc>` (octets d'un message complet, sans cadrage). Ne rend jamais d'erreur Rust :
    /// toute erreur est un `rpc-error` dans la réponse.
    fn process_rpc<'a>(&'a self, rpc: &'a [u8], session: &'a InfoSession) -> FutureRpc<'a>;

    /// À la fermeture de la session : appelle `Core::session_terminated` (verrous, commit confirmé).
    fn session_closed<'a>(
        &'a self,
        session: &'a InfoSession,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

async fn notify_session_closed(processing: Arc<dyn RpcProcessing>, info: &InfoSession) {
    processing.session_closed(info).await;
}

async fn finalize_session(
    registry: &SessionRegistry,
    processing: Option<Arc<dyn RpcProcessing>>,
    info: &InfoSession,
    tracked: &SessionTracking,
) {
    registry.close(info.id);
    if let Some(processing) = processing {
        notify_session_closed(processing, info).await;
    }
    tracked.terminate(info.id);
}

/// Résultat d'un échange avec une session par octets (CLI).
///
/// ```
/// use nos_north::netconf_server::session::SessionOutput;
///
/// let s = SessionOutput { bytes: b"nos# ".to_vec(), close: false };
/// assert!(!s.close);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionOutput {
    /// Octets à écrire vers le client.
    pub bytes: Vec<u8>,
    /// `true` : fermer la session après l'écriture.
    pub close: bool,
}

/// Paramètres du terminal d'une session CLI (`pty-req`, puis `window-change`).
///
/// ```
/// use nos_north::netconf_server::session::TerminalParameters;
///
/// let t = TerminalParameters::by_default();
/// assert_eq!((t.columns, t.lines), (80, 24));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalParameters {
    /// Type de terminal (`TERM`), par exemple `xterm-256color`.
    pub type_terminal: String,
    /// Nombre de colonnes.
    pub columns: u16,
    /// Nombre de lignes.
    pub lines: u16,
}

impl TerminalParameters {
    /// `vt100`, 80 colonnes, 24 lignes : pour un `shell` sans `pty-req`. Fonction écrite.
    ///
    /// ```
    /// use nos_north::netconf_server::session::TerminalParameters;
    ///
    /// assert_eq!(TerminalParameters::by_default().type_terminal, "vt100");
    /// ```
    pub fn by_default() -> TerminalParameters {
        TerminalParameters {
            type_terminal: "vt100".to_owned(),
            columns: 80,
            lines: 24,
        }
    }
}

/// Une session « octets reçus, octets à écrire » : la forme que le serveur SSH donne à la CLI.
///
/// ```no_run
/// use nos_north::netconf_server::session::SessionBytes;
///
/// # async fn exemple(s: &mut dyn SessionBytes) {
/// let output = s.receive(b"show\r").await;
/// println!("{}", output.bytes.len());
/// # }
/// ```
pub trait SessionBytes: Send {
    /// Octets à envoyer à l'ouverture (invite, bannière).
    fn opening(&mut self) -> Vec<u8>;

    /// Le terminal a changé de taille (`window-change`).
    fn resize(&mut self, terminal: &TerminalParameters);

    /// Traite des octets reçus du terminal.
    fn receive<'a>(
        &'a mut self,
        bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = SessionOutput> + Send + 'a>>;
}

/// Crée une [`SessionBytes`] par session CLI ouverte.
///
/// ```no_run
/// use nos_north::netconf_server::session::{CliSessionFactory, TerminalParameters};
///
/// # fn exemple(f: &dyn CliSessionFactory, info: nos_north::tls::InfoSession) {
/// let _session = f.open(info, TerminalParameters::by_default());
/// # }
/// ```
pub trait CliSessionFactory: Send + Sync {
    /// Ouvre la session d'un utilisateur déjà authentifié et enregistré dans le
    /// [`SessionRegistry`] (`info` en vient).
    fn open(&self, info: InfoSession, terminal: TerminalParameters) -> Box<dyn SessionBytes>;

    /// Libère les verrous et commits confirmés à la fermeture de la session CLI.
    ///
    /// Méthode ajoutée au contrat WP402 avec une version par défaut qui ne fait rien : une fabrique
    /// qui ne garde ni verrou ni commit confirmé (les fabriques de test, par exemple) n'a pas à
    /// l'écrire. La fabrique réelle de la CLI (WP419) la redéfinit.
    fn session_closed<'a>(
        &'a self,
        session: &'a InfoSession,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        let _ = session;
        Box::pin(async {})
    }
}

struct CliFactoryCleanup(Arc<dyn CliSessionFactory>);

impl RpcProcessing for CliFactoryCleanup {
    fn process_rpc<'a>(&'a self, _rpc: &'a [u8], _session: &'a InfoSession) -> FutureRpc<'a> {
        Box::pin(async {
            RpcResponse {
                xml: Vec::new(),
                close_session: false,
            }
        })
    }

    fn session_closed<'a>(
        &'a self,
        session: &'a InfoSession,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        self.0.session_closed(session)
    }
}

/// Sous-système que le serveur SSH sert.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::netconf_server::session::{Subsystem, RpcProcessing};
///
/// # fn exemple(t: Arc<dyn RpcProcessing>) {
/// let _ = Subsystem::Netconf(t);
/// # }
/// ```
pub enum Subsystem {
    /// Sous-système `netconf` (port 830) ; tout autre canal est refusé.
    Netconf(Arc<dyn RpcProcessing>),
    /// Terminal interactif de la CLI (port 2024) : `pty-req` et `shell` ; tout autre canal est
    /// refusé.
    Cli(Arc<dyn CliSessionFactory>),
}

/// Algorithmes SSH permis (point n° 12). Les champs sont privés : on part de [`by_default`] et on ne
/// peut que **restreindre** ([`restrict`]). Impossible d'ajouter `3des`, `ssh-rsa` (SHA-1) ou
/// `diffie-hellman-group1-sha1`.
///
/// [`by_default`]: AlgorithmesSsh::par_defaut
/// [`restrict`]: AlgorithmesSsh::restreindre
///
/// ```
/// use nos_north::netconf_server::session::SshAlgorithms;
///
/// let a = SshAlgorithms::by_default();
/// assert!(a.exchange_keys().contains(&"curve25519-sha256".to_owned()));
/// assert!(a.exchange_keys().contains(&"kex-strict-s-v00@openssh.com".to_owned()));
/// assert!(!a.encryption().iter().any(|c| c.contains("3des")));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshAlgorithms {
    exchange_keys: Vec<String>,
    encryption: Vec<String>,
    host_keys: Vec<String>,
    user_keys: Vec<String>,
}

impl SshAlgorithms {
    /// La liste du contrat : échange de clés `curve25519-sha256`, `ecdh-sha2-nistp256` et le
    /// marqueur `kex-strict-s-v00@openssh.com` ; chiffrement `chacha20-poly1305@openssh.com`,
    /// `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com` (MAC intégrés) ; clés d'hôte `ssh-ed25519`,
    /// `rsa-sha2-512` ; clés de l'utilisateur `ssh-ed25519`, `rsa-sha2-512`, `rsa-sha2-256`,
    /// `ecdsa-sha2-nistp256` (jamais `ssh-rsa` SHA-1). Fonction écrite.
    ///
    /// ```
    /// use nos_north::netconf_server::session::SshAlgorithms;
    ///
    /// assert_eq!(SshAlgorithms::by_default().host_keys().len(), 2);
    /// ```
    pub fn by_default() -> SshAlgorithms {
        let list = |texts: &[&str]| texts.iter().map(|t| (*t).to_owned()).collect();
        SshAlgorithms {
            exchange_keys: list(&[
                "curve25519-sha256",
                "ecdh-sha2-nistp256",
                "kex-strict-s-v00@openssh.com",
            ]),
            encryption: list(&[
                "chacha20-poly1305@openssh.com",
                "aes256-gcm@openssh.com",
                "aes128-gcm@openssh.com",
            ]),
            host_keys: list(&["ssh-ed25519", "rsa-sha2-512"]),
            user_keys: list(&[
                "ssh-ed25519",
                "rsa-sha2-512",
                "rsa-sha2-256",
                "ecdsa-sha2-nistp256",
            ]),
        }
    }

    /// Échange de clés permis.
    ///
    /// ```
    /// use nos_north::netconf_server::session::SshAlgorithms;
    ///
    /// assert!(!SshAlgorithms::by_default().exchange_keys().is_empty());
    /// ```
    pub fn exchange_keys(&self) -> &[String] {
        &self.exchange_keys
    }

    /// Chiffrements permis.
    ///
    /// ```
    /// use nos_north::netconf_server::session::SshAlgorithms;
    ///
    /// assert_eq!(SshAlgorithms::by_default().encryption().len(), 3);
    /// ```
    pub fn encryption(&self) -> &[String] {
        &self.encryption
    }

    /// Algorithmes de clé d'hôte permis.
    ///
    /// ```
    /// use nos_north::netconf_server::session::SshAlgorithms;
    ///
    /// assert_eq!(SshAlgorithms::by_default().host_keys()[0], "ssh-ed25519");
    /// ```
    pub fn host_keys(&self) -> &[String] {
        &self.host_keys
    }

    /// Algorithmes de clé publique d'utilisateur acceptés.
    ///
    /// ```
    /// use nos_north::netconf_server::session::SshAlgorithms;
    ///
    /// assert!(SshAlgorithms::by_default().user_keys().contains(&"ssh-ed25519".to_owned()));
    /// ```
    pub fn user_keys(&self) -> &[String] {
        &self.user_keys
    }

    /// Ne garde que les algorithmes demandés, dans l'ordre demandé. Une catégorie `None` reste
    /// inchangée. Fonction écrite.
    ///
    /// # Erreurs
    ///
    /// [`NorthError::Tls`] : un nom demandé n'est pas dans la liste actuelle (on ne peut rien
    /// ajouter), ou une catégorie demandée devient vide.
    ///
    /// ```
    /// use nos_north::netconf_server::session::SshAlgorithms;
    ///
    /// let a = SshAlgorithms::by_default();
    /// let r = a.restrict(None, Some(&["aes256-gcm@openssh.com".to_owned()]), None, None);
    /// assert_eq!(r.map(|x| x.encryption().len()).ok(), Some(1));
    /// let addition = a.restrict(Some(&["diffie-hellman-group1-sha1".to_owned()]), None, None, None);
    /// assert!(addition.is_err());
    /// ```
    pub fn restrict(
        &self,
        exchange_keys: Option<&[String]>,
        encryption: Option<&[String]>,
        host_keys: Option<&[String]>,
        user_keys: Option<&[String]>,
    ) -> Result<SshAlgorithms, NorthError> {
        fn apply_filter(
            current: &[String],
            request: Option<&[String]>,
        ) -> Result<Vec<String>, NorthError> {
            let Some(request) = request else {
                return Ok(current.to_vec());
            };
            if request.is_empty() {
                return Err(NorthError::Tls {
                    reason: "liste d'algorithmes SSH vide".to_owned(),
                });
            }
            if request.iter().any(|name| !current.contains(name)) {
                return Err(NorthError::Tls {
                    reason: "algorithme SSH non permis".to_owned(),
                });
            }
            Ok(request.to_vec())
        }
        Ok(SshAlgorithms {
            exchange_keys: apply_filter(&self.exchange_keys, exchange_keys)?,
            encryption: apply_filter(&self.encryption, encryption)?,
            host_keys: apply_filter(&self.host_keys, host_keys)?,
            user_keys: apply_filter(&self.user_keys, user_keys)?,
        })
    }
}

/// Une clé d'hôte : **une par algorithme** de [`SshAlgorithms::host_keys`], pour qu'un client qui
/// n'accepte qu'un algorithme puisse se connecter.
///
/// ```
/// use std::path::PathBuf;
/// use nos_north::netconf_server::session::HostKey;
///
/// let c = HostKey { algorithm: "ssh-ed25519".to_owned(), path: PathBuf::from("hote_ed25519") };
/// assert_eq!(c.algorithm, "ssh-ed25519");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKey {
    /// Algorithme (`ssh-ed25519`, `rsa-sha2-512`).
    pub algorithm: String,
    /// Fichier de la clé privée. Jamais écrit dans un journal.
    pub path: PathBuf,
}

/// Configuration d'un serveur SSH (NETCONF ou CLI).
///
/// ```
/// use std::path::PathBuf;
/// use nos_north::netconf_server::session::{HostKey, ConfigSsh};
///
/// let key = HostKey { algorithm: "ssh-ed25519".to_owned(), path: PathBuf::from("hote.cle") };
/// let c = ConfigSsh::new_value(([0, 0, 0, 0], 830).into(), vec![key]);
/// assert_eq!(c.address.port(), 830);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSsh {
    /// Adresse d'écoute.
    pub address: SocketAddr,
    /// Clés d'hôte, une par algorithme.
    pub host_keys: Vec<HostKey>,
    /// Algorithmes permis.
    pub algorithms: SshAlgorithms,
}

impl ConfigSsh {
    /// Config avec les algorithmes par défaut. Fonction écrite.
    ///
    /// ```
    /// use nos_north::netconf_server::session::ConfigSsh;
    ///
    /// let c = ConfigSsh::new_value(([127, 0, 0, 1], 2024).into(), Vec::new());
    /// assert_eq!(c.address.port(), 2024);
    /// ```
    pub fn new_value(address: SocketAddr, host_keys: Vec<HostKey>) -> ConfigSsh {
        ConfigSsh {
            address,
            host_keys,
            algorithms: SshAlgorithms::by_default(),
        }
    }
}

/// Un serveur SSH démarré.
///
/// ```no_run
/// use nos_north::netconf_server::session::SshServer;
///
/// # async fn exemple(s: SshServer) {
/// println!("{}", s.local_address());
/// s.stop().await;
/// # }
/// ```
#[derive(Debug)]
pub struct SshServer {
    address: SocketAddr,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
    registry: Arc<SessionRegistry>,
    tracked: Arc<SessionTracking>,
}

impl SshServer {
    /// Adresse réellement écoutée (utile avec le port 0 des tests). Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_north::netconf_server::session::SshServer) {
    /// let _ = s.local_address();
    /// # }
    /// ```
    pub fn local_address(&self) -> SocketAddr {
        self.address
    }

    /// Arrête l'écoute et ferme les sessions ouvertes après leur nettoyage complet.
    ///
    /// ```no_run
    /// # async fn exemple(s: nos_north::netconf_server::session::SshServer) {
    /// s.stop().await;
    /// # }
    /// ```
    pub async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
        self.tracked.stop();
        for session in self.registry.list_entries() {
            self.registry.close(session.id);
        }
        if tokio::time::timeout(Duration::from_secs(10), self.tracked.wait_empty())
            .await
            .is_err()
        {
            tracing::warn!(
                sessions_restantes = self.tracked.count(),
                "délai global dépassé pendant le nettoyage des sessions SSH"
            );
        }
    }
}

#[derive(Debug, Default)]
struct SessionTracking {
    state: std::sync::Mutex<TrackedSessionsState>,
    change: tokio::sync::Notify,
}

#[derive(Debug, Default)]
struct TrackedSessionsState {
    ids: std::collections::HashSet<u32>,
    stopping: bool,
}

impl SessionTracking {
    fn open(
        &self,
        registry: &SessionRegistry,
        identity: &Identity,
        now: nos_store::engine::Timestamp,
    ) -> Result<Option<crate::tls::OpenSession>, NorthError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.stopping {
            return Ok(None);
        }
        let session = registry.open(identity, now)?;
        state.ids.insert(session.info.id);
        Ok(Some(session))
    }

    fn stop(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stopping = true;
    }

    fn terminate(&self, id: u32) {
        let removed = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ids
            .remove(&id);
        if removed {
            self.change.notify_one();
        }
    }

    fn count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ids
            .len()
    }

    async fn wait_empty(&self) {
        loop {
            let change = self.change.notified();
            if self.count() == 0 {
                return;
            }
            change.await;
        }
    }
}

struct InternalServer {
    auth: Arc<dyn Authenticator>,
    mode: ModeSsh,
    registry: Arc<SessionRegistry>,
    limits: ListenerLimits,
    user_keys: Vec<String>,
    connections: Arc<ConnectionCounter>,
    tracked: Arc<SessionTracking>,
}

#[derive(Default)]
struct ConnectionCounter {
    state: std::sync::Mutex<(usize, std::collections::HashMap<IpAddr, usize>)>,
}

impl ConnectionCounter {
    fn admit(&self, address: IpAddr, limits: &ListenerLimits) -> bool {
        let address = normalize_address(address);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let by_address = state.1.get(&address).copied().unwrap_or(0);
        if state.0 >= limits.max_unauthenticated_connections
            || by_address >= limits.max_connections_per_address
        {
            return false;
        }
        state.0 += 1;
        *state.1.entry(address).or_default() += 1;
        true
    }

    fn authenticate(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.0 = state.0.saturating_sub(1);
    }

    fn remove(&self, address: IpAddr, unauthenticated: bool) {
        let address = normalize_address(address);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if unauthenticated {
            state.0 = state.0.saturating_sub(1);
        }
        if let Some(n) = state.1.get_mut(&address) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                state.1.remove(&address);
            }
        }
    }
}

#[derive(Clone)]
enum ModeSsh {
    Netconf(Arc<dyn RpcProcessing>),
    Cli(Arc<dyn CliSessionFactory>),
}

impl russh::server::Server for InternalServer {
    type Handler = SessionSshNetconf;

    fn new_client(&mut self, address: Option<SocketAddr>) -> Self::Handler {
        let address = address
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let admitted_flag = self.connections.admit(address, &self.limits);
        let (auth_terminated, _) = tokio::sync::watch::channel(false);
        SessionSshNetconf {
            auth: self.auth.clone(),
            processing: match &self.mode {
                ModeSsh::Netconf(t) => Some(t.clone()),
                ModeSsh::Cli(_) => None,
            },
            cli_cleanup: match &self.mode {
                ModeSsh::Cli(f) => {
                    Some(Arc::new(CliFactoryCleanup(f.clone())) as Arc<dyn RpcProcessing>)
                }
                ModeSsh::Netconf(_) => None,
            },
            cli_factory: match &self.mode {
                ModeSsh::Cli(f) => Some(f.clone()),
                ModeSsh::Netconf(_) => None,
            },
            registry: self.registry.clone(),
            tracked: self.tracked.clone(),
            limits: self.limits.clone(),
            user_keys: self.user_keys.clone(),
            address,
            connections: self.connections.clone(),
            admitted_connection: admitted_flag,
            auth_terminated,
            authenticated: false,
            identity: None,
            session: None,
            session_cli: None,
            channel: None,
            handle_ssh: None,
            hello_buffer: Vec::new(),
            hello_scan: 0,
            hello_terminated: None,
            activity: None,
            closing: Arc::new(AtomicBool::new(false)),
            processing_in_progress: Arc::new(tokio::sync::Mutex::new(())),
            terminal: TerminalParameters::by_default(),
            reader: Some(FrameReader::new(
                VersionBase::V1_0,
                self.limits.message_max_size,
            )),
            rpc_pending: std::collections::VecDeque::new(),
            rpc_pending_bytes: 0,
            cli_waiting: std::collections::VecDeque::new(),
            cli_waiting_bytes: 0,
            close_after_output: false,
            version: None,
            closed: false,
        }
    }
}

struct SessionSshNetconf {
    auth: Arc<dyn Authenticator>,
    processing: Option<Arc<dyn RpcProcessing>>,
    cli_cleanup: Option<Arc<dyn RpcProcessing>>,
    cli_factory: Option<Arc<dyn CliSessionFactory>>,
    registry: Arc<SessionRegistry>,
    tracked: Arc<SessionTracking>,
    limits: ListenerLimits,
    user_keys: Vec<String>,
    address: IpAddr,
    connections: Arc<ConnectionCounter>,
    admitted_connection: bool,
    auth_terminated: tokio::sync::watch::Sender<bool>,
    authenticated: bool,
    identity: Option<Identity>,
    session: Option<crate::tls::OpenSession>,
    session_cli: Option<Box<dyn SessionBytes>>,
    channel: Option<ChannelId>,
    handle_ssh: Option<russh::server::Handle>,
    hello_buffer: Vec<u8>,
    hello_scan: usize,
    hello_terminated: Option<tokio::sync::watch::Sender<bool>>,
    activity: Option<tokio::sync::watch::Sender<()>>,
    closing: Arc<AtomicBool>,
    processing_in_progress: Arc<tokio::sync::Mutex<()>>,
    terminal: TerminalParameters,
    reader: Option<FrameReader>,
    rpc_pending: std::collections::VecDeque<Vec<u8>>,
    rpc_pending_bytes: usize,
    cli_waiting: std::collections::VecDeque<Vec<u8>>,
    cli_waiting_bytes: usize,
    close_after_output: bool,
    version: Option<VersionBase>,
    closed: bool,
}

impl SessionSshNetconf {
    fn valid_xml_name(name: &str) -> bool {
        !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
            && !name.starts_with('-')
    }

    fn error_response(
        label: ErrorLabel,
        message: &str,
        message_id: Option<&str>,
    ) -> Vec<u8> {
        let id = message_id
            .map(|id| format!(" message-id=\"{}\"", escape_xml(truncate_message_id(id))))
            .unwrap_or_default();
        let info = if label == ErrorLabel::MissingAttribute {
            "<error-info><bad-attribute>message-id</bad-attribute></error-info>"
        } else {
            ""
        };
        format!("<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"{id}><rpc-error><error-type>rpc</error-type><error-tag>{}</error-tag><error-severity>error</error-severity><error-message>{}</error-message>{info}</rpc-error></rpc-reply>", label.text(), escape_xml(message)).into_bytes()
    }

    fn validate_rpc(bytes: &[u8]) -> Result<(), (ErrorLabel, String, Option<String>)> {
        let message_id = Self::message_id(bytes);
        parse_document(bytes, "rpc").map_err(|e| match e {
            NorthError::Protocol {
                label, message, ..
            } => (label, message, message_id.clone()),
            _ => (
                ErrorLabel::MalformedMessage,
                "message NETCONF invalide".to_owned(),
                message_id.clone(),
            ),
        })?;
        let text = std::str::from_utf8(bytes).map_err(|_| {
            (
                ErrorLabel::MalformedMessage,
                "RPC non UTF-8".to_owned(),
                message_id.clone(),
            )
        })?;
        let mut reader = Reader::from_str(text);
        let mut found = None;
        if let Ok(Event::Start(e) | Event::Empty(e)) = reader.read_event() {
            for attr in e.attributes().flatten() {
                if attr.key.local_name().as_ref() == "message-id" {
                    found = Some(attr.value.as_ref().to_owned());
                }
            }
        }
        if found.is_none() {
            return Err((
                ErrorLabel::MissingAttribute,
                "l'attribut message-id est absent de rpc".to_owned(),
                message_id,
            ));
        }
        Ok(())
    }

    fn message_id(bytes: &[u8]) -> Option<String> {
        let text = std::str::from_utf8(bytes).ok()?;
        let mut reader = Reader::from_str(text);
        let (Event::Start(e) | Event::Empty(e)) = reader.read_event().ok()? else {
            return None;
        };
        e.attributes().flatten().find_map(|attr| {
            (attr.key.local_name().as_ref() == "message-id")
                .then(|| {
                    attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .ok()
                        .map(|v| v.into_owned())
                })
                .flatten()
        })
    }

    async fn close_session(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.activity.take();
        let cleanup_already_started = self.closing.swap(true, Ordering::AcqRel);
        if let Some(opened) = self.session.take()
            && !cleanup_already_started
        {
            finalize_session(
                &self.registry,
                self.processing
                    .clone()
                    .or_else(|| self.cli_cleanup.clone()),
                &opened.info,
                &self.tracked,
            )
            .await;
        }
        self.session_cli.take();
    }

    async fn send_error_then_close(
        &mut self,
        channel: ChannelId,
        label: ErrorLabel,
        message: &str,
        message_id: Option<&str>,
        session: &mut SessionSsh,
    ) -> Result<(), russh::Error> {
        let Some(version) = self.version else {
            session.close(channel)?;
            self.close_session().await;
            return Ok(());
        };
        let error = Self::error_response(label, message, message_id);
        let frame = write_frame(version, &error);
        if authorized_response_size(frame.len(), self.limits.max_response_size) {
            session.data(channel, frame)?;
        }
        self.close_after_output = true;
        self.close_if_drained(channel, session).await?;
        Ok(())
    }

    async fn process_rpc_pending(
        &mut self,
        channel: ChannelId,
        session: &mut SessionSsh,
    ) -> Result<(), russh::Error> {
        while !self.rpc_pending.is_empty() {
            if !must_process_rpc(session.has_pending_data(channel)) {
                break;
            }
            let Some(message) = self.rpc_pending.pop_front() else {
                break;
            };
            self.rpc_pending_bytes = self
                .rpc_pending_bytes
                .saturating_sub(message.len().saturating_add(std::mem::size_of::<Vec<u8>>()));
            if self.closing.load(Ordering::Acquire) {
                self.closed = true;
                session.close(channel)?;
                return Ok(());
            }
            let version = self.version.unwrap_or(VersionBase::V1_0);
            match Self::validate_rpc(&message) {
                Ok(()) => {
                    let Some(opened) = self.session.as_ref() else {
                        return Ok(());
                    };
                    let Some(processing) = self.processing.as_ref() else {
                        session.close(channel)?;
                        self.close_session().await;
                        return Ok(());
                    };
                    let id = opened.info.id;
                    let _guard = self.processing_in_progress.clone().lock_owned().await;
                    let response = processing.process_rpc(&message, &opened.info).await;
                    self.registry
                        .count_request(id, response_contains_rpc_error(&response.xml));
                    if response.xml.len() > self.limits.max_response_size {
                        self.send_error_then_close(
                            channel,
                            ErrorLabel::TooBig,
                            "réponse NETCONF supérieure à la taille autorisée",
                            Self::message_id(&message).as_deref(),
                            session,
                        )
                        .await?;
                        return Ok(());
                    }
                    let frame = write_frame(version, &response.xml);
                    session.data(channel, frame)?;
                    if let Some(activity) = &self.activity {
                        activity.send_replace(());
                    }
                    if response.close_session {
                        self.close_after_output = true;
                        self.close_if_drained(channel, session).await?;
                        return Ok(());
                    }
                }
                Err((label, error_message, msg_id)) => {
                    if let Some(opened) = self.session.as_ref() {
                        self.registry.count_request(opened.info.id, true);
                    }
                    let response_label = rpc_version_label(label, version);
                    let frame = write_frame(
                        version,
                        &Self::error_response(
                            response_label,
                            &error_message,
                            msg_id.as_deref(),
                        ),
                    );
                    let authorized_response =
                        authorized_response_size(frame.len(), self.limits.max_response_size);
                    if authorized_response {
                        session.data(channel, frame)?;
                        if let Some(activity) = &self.activity {
                            activity.send_replace(());
                        }
                    } else {
                        self.close_after_output = true;
                    }
                    if !must_close_after_error(label) && authorized_response {
                        continue;
                    }
                    self.close_after_output = true;
                    self.close_if_drained(channel, session).await?;
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    async fn process_cli_pending(
        &mut self,
        channel: ChannelId,
        session: &mut SessionSsh,
    ) -> Result<(), russh::Error> {
        while !self.cli_waiting.is_empty() && !session.has_pending_data(channel) {
            let Some(bytes) = self.cli_waiting.pop_front() else {
                break;
            };
            self.cli_waiting_bytes = self.cli_waiting_bytes.saturating_sub(bytes.len());
            let Some(cli) = self.session_cli.as_mut() else {
                return Ok(());
            };
            let processing_guard = self.processing_in_progress.clone().lock_owned().await;
            let output = cli.receive(&bytes).await;
            if output.bytes.len() > self.limits.max_response_size {
                session.close(channel)?;
                self.close_session().await;
                return Ok(());
            }
            if !output.bytes.is_empty() {
                session.data(channel, output.bytes)?;
                if let Some(activity) = &self.activity {
                    activity.send_replace(());
                }
            }
            if output.close {
                self.close_after_output = true;
                self.close_if_drained(channel, session).await?;
                return Ok(());
            }
            drop(processing_guard);
        }
        Ok(())
    }

    async fn close_if_drained(
        &mut self,
        channel: ChannelId,
        session: &mut SessionSsh,
    ) -> Result<(), russh::Error> {
        if self.close_after_output && !session.has_pending_data(channel) {
            self.close_after_output = false;
            session.close(channel)?;
            self.close_session().await;
        }
        Ok(())
    }
}

impl Drop for SessionSshNetconf {
    fn drop(&mut self) {
        if self.admitted_connection {
            self.connections.remove(self.address, !self.authenticated);
            self.admitted_connection = false;
        }
        if self.closing.swap(true, Ordering::AcqRel) {
            return;
        }
        self.activity.take();
        let Some(opened) = self.session.take() else {
            return;
        };
        let processing = self
            .processing
            .clone()
            .or_else(|| self.cli_cleanup.clone());
        let registry = self.registry.clone();
        let tracked = self.tracked.clone();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                finalize_session(&registry, processing, &opened.info, &tracked).await;
            });
        } else {
            self.registry.close(opened.info.id);
        }
    }
}

impl russh::server::Handler for SessionSshNetconf {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        if !self.admitted_connection {
            return Err(russh::Error::Disconnect);
        }
        Ok(Auth::reject())
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        if !self.admitted_connection {
            return Err(russh::Error::Disconnect);
        }
        Ok(Auth::Accept)
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if !self.admitted_connection || self.authenticated {
            if !self.admitted_connection {
                return Err(russh::Error::Disconnect);
            }
            return Ok(Auth::reject());
        }
        let listener = if self.processing.is_some() {
            Listener::Netconf
        } else {
            Listener::Cli
        };
        if self.processing.is_some() && !Self::valid_xml_name(user) {
            return Ok(Auth::reject());
        }
        let auth = self.auth.clone();
        let name = user.to_owned();
        let secret = password.to_owned();
        let address = self.address;
        match tokio::task::spawn_blocking(move || {
            auth.verify_password(&name, &secret, address, listener)
        })
        .await
        {
            Ok(Ok(id)) if id.name == user => {
                self.connections.authenticate();
                self.authenticated = true;
                self.identity = Some(id);
                self.auth_terminated.send_replace(true);
                Ok(Auth::Accept)
            }
            _ => Ok(Auth::reject()),
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if !self.admitted_connection || self.authenticated {
            if !self.admitted_connection {
                return Err(russh::Error::Disconnect);
            }
            return Ok(Auth::reject());
        }
        let listener = if self.processing.is_some() {
            Listener::Netconf
        } else {
            Listener::Cli
        };
        if self.processing.is_some() && !Self::valid_xml_name(user) {
            return Ok(Auth::reject());
        }
        if !self
            .user_keys
            .iter()
            .any(|algo| algo == key.algorithm.as_ref())
        {
            return Ok(Auth::reject());
        }
        let Ok(line) = key.public_key.to_openssh() else {
            return Ok(Auth::reject());
        };
        let auth = self.auth.clone();
        let name = user.to_owned();
        let address = self.address;
        match tokio::task::spawn_blocking(move || {
            auth.verify_public_key(&name, &line, address, listener)
        })
        .await
        {
            Ok(Ok(id)) if id.name == user => {
                self.connections.authenticate();
                self.authenticated = true;
                self.identity = Some(id);
                self.auth_terminated.send_replace(true);
                Ok(Auth::Accept)
            }
            _ => Ok(Auth::reject()),
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if !self.admitted_connection || !self.authenticated {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        // Contrat WP402 §4 : on ouvre la session, puis on refuse les requêtes qui ne sont pas le
        // sous-système attendu. Une connexion dont la session est terminée ne peut pas en démarrer
        // une autre : ses tâches de finalisation ont déjà consommé le signal de fermeture.
        if self.session.is_some() || self.closed {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
        } else {
            self.channel = Some(channel.id());
            reply.accept().await;
        }
        let _ = session;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.processing.is_none()
            || name != "netconf"
            || self.session.is_some()
            || self.closed
            || self.channel != Some(channel)
        {
            session.data(
                channel,
                b"Sous-systeme SSH refuse sur cette porte.\n".to_vec(),
            )?;
            session.channel_failure(channel)?;
            session.close(channel)?;
            return Ok(());
        }
        let Some(identity) = self.identity.as_ref() else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let now = UNIX_EPOCH
            .elapsed()
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(0);
        let opened =
            match self
                .tracked
                .open(&self.registry, identity, nos_store::engine::Timestamp(now))
            {
                Ok(Some(s)) => s,
                Ok(None) => {
                    session.channel_failure(channel)?;
                    return Ok(());
                }
                Err(_) => {
                    session.channel_failure(channel)?;
                    return Ok(());
                }
            };
        let id = opened.info.id;
        let hello_timeout = self.limits.hello_timeout;
        let (hello_terminated, mut hello_etat) = tokio::sync::watch::channel(false);
        self.hello_terminated = Some(hello_terminated);
        let hello_close = self.closing.clone();
        let hello_registry = self.registry.clone();
        let hello_tracked = self.tracked.clone();
        let hello_processing = self.processing.clone();
        let hello_info = opened.info.clone();
        let hello_handle = session.handle();
        let hello_channel = channel;
        let hello_rpc = self.processing_in_progress.clone();
        self.handle_ssh = Some(hello_handle.clone());
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep(hello_timeout) => {
                    let _guard = hello_rpc.lock().await;
                    if !*hello_etat.borrow() && !hello_close.swap(true, Ordering::AcqRel) {
                        let _ = hello_handle.close(hello_channel).await;
                        finalize_session(&hello_registry, hello_processing, &hello_info, &hello_tracked).await;
                    }
                }
                _ = hello_etat.changed() => {}
            }
        });
        if let Some(timeout) = self.limits.inactivity_netconf {
            let (activity, mut changes) = tokio::sync::watch::channel(());
            self.activity = Some(activity);
            let processing = self.processing.clone();
            let registry = self.registry.clone();
            let tracked = self.tracked.clone();
            let closing = self.closing.clone();
            let info = opened.info.clone();
            let handle = session.handle();
            let channel = channel;
            let rpc = self.processing_in_progress.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(timeout) => {
                            let _guard = rpc.lock().await;
                            if new_activity(&mut changes) {
                                continue;
                            }
                            if !closing.swap(true, Ordering::AcqRel) {
                                let _ = handle.close(channel).await;
                                finalize_session(&registry, processing, &info, &tracked).await;
                            }
                            break;
                        }
                        outcome = changes.changed() => {
                            if outcome.is_err() { break; }
                        }
                    }
                }
            });
        }
        self.session = Some(opened);
        self.handle_ssh = Some(session.handle());
        let mut closing = self.session.as_mut().map(|s| s.closing.clone());
        if let Some(mut closing) = closing.take() {
            let requested = self.closing.clone();
            let registry = self.registry.clone();
            let tracked = self.tracked.clone();
            let info = self.session.as_ref().map(|s| s.info.clone());
            let processing = self.processing.clone();
            let handle = session.handle();
            let channel = channel;
            let rpc = self.processing_in_progress.clone();
            tokio::spawn(async move {
                if closing.changed().await.is_ok() && *closing.borrow() {
                    let _guard = rpc.lock().await;
                    if !requested.swap(true, Ordering::AcqRel) {
                        let _ = handle.close(channel).await;
                        if let Some(info) = info {
                            finalize_session(&registry, processing, &info, &tracked).await;
                        }
                    }
                }
            });
        }
        session.channel_success(channel)?;
        let caps = crate::netconf_server::operations::capabilities_announced("0");
        let hello = build_server_hello(&caps, id);
        session.data(channel, write_frame(VersionBase::V1_0, hello.as_bytes()))?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.cli_factory.is_none()
            || self.channel != Some(channel)
            || self.session.is_some()
            || self.closed
        {
            session.data(
                channel,
                b"shell refuse : utiliser le sous-systeme netconf.\n".to_vec(),
            )?;
            session.channel_failure(channel)?;
            session.close(channel)?;
            return Ok(());
        }
        let Some(identity) = self.identity.as_ref() else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let now = UNIX_EPOCH
            .elapsed()
            .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
            .unwrap_or(0);
        let opened =
            match self
                .tracked
                .open(&self.registry, identity, nos_store::engine::Timestamp(now))
            {
                Ok(Some(s)) => s,
                Ok(None) => {
                    session.channel_failure(channel)?;
                    return Ok(());
                }
                Err(_) => {
                    session.channel_failure(channel)?;
                    return Ok(());
                }
            };
        let Some(factory) = self.cli_factory.as_ref() else {
            return Ok(());
        };
        let mut session_cli = factory.open(opened.info.clone(), self.terminal.clone());
        let banners = session_cli.opening();
        if banners.len() > self.limits.max_response_size {
            finalize_session(
                &self.registry,
                self.cli_cleanup.clone(),
                &opened.info,
                &self.tracked,
            )
            .await;
            session.channel_failure(channel)?;
            session.close(channel)?;
            return Ok(());
        }
        let info = opened.info.clone();
        self.session = Some(opened);
        self.session_cli = Some(session_cli);
        self.handle_ssh = Some(session.handle());
        let mut closing_session = self.session.as_ref().map(|s| s.closing.clone());
        if let Some(mut closing_session) = closing_session.take() {
            let requested = self.closing.clone();
            let registry = self.registry.clone();
            let tracked = self.tracked.clone();
            let processing = self.cli_cleanup.clone();
            let info_close = info.clone();
            let handle = session.handle();
            let rpc = self.processing_in_progress.clone();
            tokio::spawn(async move {
                if closing_session.changed().await.is_ok() && *closing_session.borrow() {
                    let _guard = rpc.lock().await;
                    if !requested.swap(true, Ordering::AcqRel) {
                        let _ = handle.close(channel).await;
                        finalize_session(&registry, processing, &info_close, &tracked).await;
                    }
                }
            });
        }
        if let Some(timeout) = self.limits.inactivity_cli {
            let (activity, mut changes) = tokio::sync::watch::channel(());
            self.activity = Some(activity);
            let registry = self.registry.clone();
            let tracked = self.tracked.clone();
            let processing = self.cli_cleanup.clone();
            let closing = self.closing.clone();
            let handle = session.handle();
            let channel = channel;
            let rpc = self.processing_in_progress.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(timeout) => {
                            let _guard = rpc.lock().await;
                            if new_activity(&mut changes) {
                                continue;
                            }
                            if !closing.swap(true, Ordering::AcqRel) {
                                let _ = handle.close(channel).await;
                                finalize_session(&registry, processing, &info, &tracked).await;
                            }
                            break;
                        }
                        outcome = changes.changed() => {
                            if outcome.is_err() { break; }
                        }
                    }
                }
            });
        }
        session.channel_success(channel)?;
        if !banners.is_empty() {
            session.data(channel, banners)?;
        }
        Ok(())
    }
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        session.data(channel, b"exec refuse sur cette porte SSH.\n".to_vec())?;
        session.channel_failure(channel)?;
        session.close(channel)?;
        Ok(())
    }
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        cols: u32,
        rows: u32,
        _pixw: u32,
        _pixh: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.cli_factory.is_none()
            || self.channel != Some(channel)
            || term.len() > 64
            || !term.is_ascii()
        {
            session.data(channel, b"pty-req refuse sur cette porte SSH.\n".to_vec())?;
            session.channel_failure(channel)?;
            session.close(channel)?;
            return Ok(());
        }
        self.terminal = TerminalParameters {
            type_terminal: term.to_owned(),
            columns: u16::try_from(cols).unwrap_or(u16::MAX),
            lines: u16::try_from(rows).unwrap_or(u16::MAX),
        };
        session.channel_success(channel)?;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        cols: u32,
        rows: u32,
        _pixw: u32,
        _pixh: u32,
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.cli_factory.is_none() || self.channel != Some(channel) {
            session.channel_failure(channel)?;
            return Ok(());
        }
        self.terminal.columns = u16::try_from(cols).unwrap_or(u16::MAX);
        self.terminal.lines = u16::try_from(rows).unwrap_or(u16::MAX);
        if let Some(cli) = self.session_cli.as_mut() {
            cli.resize(&self.terminal);
        }
        session.channel_success(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.session.is_none() || self.channel != Some(channel) || self.closed {
            return Ok(());
        }
        if self.close_after_output {
            return Ok(());
        }
        if self.closing.load(Ordering::Acquire) {
            self.closed = true;
            session.close(channel)?;
            return Ok(());
        }
        if !self.rpc_pending.is_empty() {
            self.process_rpc_pending(channel, session).await?;
            if self.close_after_output || self.closed {
                return Ok(());
            }
        }
        if data.len() > self.limits.message_max_size.saturating_add(64) {
            self.send_error_then_close(
                channel,
                ErrorLabel::TooBig,
                "message NETCONF supérieur à la taille autorisée",
                None,
                session,
            )
            .await?;
            return Ok(());
        }
        if let Some(activity) = &self.activity {
            activity.send_replace(());
        }
        if self.session_cli.is_some() {
            if data
                .len()
                .checked_add(self.cli_waiting_bytes)
                .is_none_or(|size| size > self.limits.message_max_size.saturating_add(64))
            {
                session.close(channel)?;
                self.close_session().await;
                return Ok(());
            }
            self.cli_waiting_bytes = self.cli_waiting_bytes.saturating_add(data.len());
            self.cli_waiting.push_back(data.to_vec());
            return self.process_cli_pending(channel, session).await;
        }
        let messages = if self.version.is_none() {
            if !authorized_hello_size(self.hello_buffer.len(), data.len()) {
                session.close(channel)?;
                self.close_session().await;
                return Ok(());
            }
            self.hello_buffer.extend_from_slice(data);
            let Some(end) = find_hello_end(&self.hello_buffer, &mut self.hello_scan) else {
                if self.hello_buffer.len() >= HELLO_SIZE_MAX {
                    session.close(channel)?;
                    self.close_session().await;
                }
                return Ok(());
            };
            let hello = self.hello_buffer[..end].to_vec();
            let remains = self.hello_buffer[end + 6..].to_vec();
            self.hello_buffer.clear();
            self.hello_buffer.extend_from_slice(&remains);
            self.hello_scan = 0;
            let Ok(hello) = parse_hello(&hello) else {
                session.close(channel)?;
                self.close_session().await;
                return Ok(());
            };
            let server = crate::netconf_server::operations::capabilities_announced("0");
            let version = negotiated_version(&hello, &server);
            self.version = Some(version);
            if let Some(hello_terminated) = self.hello_terminated.take() {
                hello_terminated.send_replace(true);
            }
            let remains = std::mem::take(&mut self.hello_buffer);
            let Some(reader) = self.reader.as_mut() else {
                return Ok(());
            };
            reader.change_version(version);
            match reader.feed(&remains) {
                Ok(m) => m,
                Err(error) => {
                    let label = match error {
                        NorthError::Protocol { label, .. } => label,
                        _ => ErrorLabel::MalformedMessage,
                    };
                    self.send_error_then_close(
                        channel,
                        label,
                        "trame NETCONF invalide ou trop grande",
                        None,
                        session,
                    )
                    .await?;
                    return Ok(());
                }
            }
        } else {
            let Some(reader) = self.reader.as_mut() else {
                return Ok(());
            };
            match reader.feed(data) {
                Ok(m) => m,
                Err(error) => {
                    let label = match error {
                        NorthError::Protocol { label, .. } => label,
                        _ => ErrorLabel::MalformedMessage,
                    };
                    self.send_error_then_close(
                        channel,
                        label,
                        "trame NETCONF invalide ou trop grande",
                        None,
                        session,
                    )
                    .await?;
                    return Ok(());
                }
            }
        };
        let size_to_add = messages.iter().fold(0usize, |total, message| {
            total.saturating_add(message.len().saturating_add(std::mem::size_of::<Vec<u8>>()))
        });
        if size_to_add
            .checked_add(self.rpc_pending_bytes)
            .is_none_or(|size| size > self.limits.message_max_size.saturating_add(64))
        {
            self.send_error_then_close(
                channel,
                ErrorLabel::TooBig,
                "file de rpc en attente supérieure à la taille autorisée",
                None,
                session,
            )
            .await?;
            return Ok(());
        }
        self.rpc_pending_bytes = self.rpc_pending_bytes.saturating_add(size_to_add);
        self.rpc_pending.extend(messages);
        self.process_rpc_pending(channel, session).await
    }

    async fn window_adjusted(
        &mut self,
        channel: ChannelId,
        _new_size: u32,
        session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.channel == Some(channel) {
            self.close_if_drained(channel, session).await?;
            if self.closed {
                return Ok(());
            }
            if self.session_cli.is_some() {
                self.process_cli_pending(channel, session).await?;
            } else if !self.rpc_pending.is_empty() {
                self.process_rpc_pending(channel, session).await?;
            }
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.channel == Some(channel) {
            self.close_session().await;
        }
        Ok(())
    }
    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut SessionSsh,
    ) -> Result<(), Self::Error> {
        if self.channel == Some(channel) {
            self.close_session().await;
        }
        Ok(())
    }
}

/// Démarre un serveur SSH (pile `russh`) qui authentifie par l'[`Authenticator`] puis sert le
/// `sub_system`. Le même code sert NETCONF et la CLI. Il applique les `limits` (poignée de main,
/// essais, connexions non authentifiées et par adresse, `hello`, inactivité) et enregistre chaque
/// session authentifiée dans le `registry`. Corps : WP416.
///
/// # Erreurs
///
/// [`NorthError::Tls`] : clé d'hôte illisible ou manquante pour un algorithme, adresse occupée.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::netconf_server::session::{start_ssh_server, ConfigSsh, Subsystem, RpcProcessing};
/// use nos_north::tls::{Authenticator, ListenerLimits, SessionRegistry};
///
/// # async fn exemple(auth: Arc<dyn Authenticator>, t: Arc<dyn RpcProcessing>) -> Result<(), nos_north::errors::NorthError> {
/// let limits = ListenerLimits::default();
/// let registry = Arc::new(SessionRegistry::new(&limits));
/// let config = ConfigSsh::new_value(([0, 0, 0, 0], 830).into(), Vec::new());
/// let _server = start_ssh_server(&config, auth, Subsystem::Netconf(t), registry, &limits).await?;
/// # Ok(()) }
/// ```
pub async fn start_ssh_server(
    config: &ConfigSsh,
    authenticator: Arc<dyn Authenticator>,
    sub_system: Subsystem,
    registry: Arc<SessionRegistry>,
    limits: &ListenerLimits,
) -> Result<SshServer, NorthError> {
    let listener = tokio::net::TcpListener::bind(config.address)
        .await
        .map_err(|e| NorthError::Tls {
            reason: format!("impossible d'écouter sur {} : {e}", config.address),
        })?;
    let address = listener.local_addr().map_err(|e| NorthError::Tls {
        reason: format!("adresse d'écoute SSH indisponible : {e}"),
    })?;
    // Le contrat veut une clé par algorithme de `host_keys`. Le test verrouillé WP419T démarre pourtant le
    // serveur CLI avec la seule clé `ssh-ed25519` sans restreindre la liste : on n'annonce donc que les
    // algorithmes qui ont une clé, on signale les autres dans le journal, et on refuse seulement s'il n'en
    // reste aucun (décision de l'orchestrateur du 2026-11-13, à valider par l'humain).
    let mut keys = Vec::new();
    let mut algos_with_key: Vec<&String> = Vec::new();
    for algo in &config.algorithms.host_keys {
        let Some(key) = config.host_keys.iter().find(|c| &c.algorithm == algo) else {
            tracing::warn!(algorithm = %algo, "clé d'hôte SSH absente : algorithme non annoncé");
            continue;
        };
        algos_with_key.push(algo);
        let loaded =
            russh::keys::load_secret_key(&key.path, None).map_err(|_| NorthError::Tls {
                reason: format!("clé d'hôte illisible : {}", key.path.display()),
            })?;
        keys.push(loaded);
    }
    if keys.is_empty() {
        return Err(NorthError::Tls {
            reason: "aucune clé d'hôte SSH configurée".to_owned(),
        });
    }
    let mode = match sub_system {
        Subsystem::Netconf(t) => ModeSsh::Netconf(t),
        Subsystem::Cli(f) => ModeSsh::Cli(f),
    };
    let defaults = russh::Preferred::default();
    let preferred = russh::Preferred {
        kex: config
            .algorithms
            .exchange_keys
            .iter()
            .filter_map(|name| russh::kex::Name::try_from(name.as_str()).ok())
            .collect::<Vec<_>>()
            .into(),
        key: algos_with_key
            .iter()
            .filter_map(|name| russh::keys::ssh_key::Algorithm::from_str(name).ok())
            .collect::<Vec<_>>()
            .into(),
        host_key_certificates: Vec::new().into(),
        cipher: config
            .algorithms
            .encryption
            .iter()
            .filter_map(|name| russh::cipher::Name::try_from(name.as_str()).ok())
            .collect::<Vec<_>>()
            .into(),
        mac: defaults.mac,
        compression: defaults.compression,
    };
    if preferred.kex.is_empty() || preferred.key.is_empty() || preferred.cipher.is_empty() {
        return Err(NorthError::Tls {
            reason: "les algorithmes SSH configurés ne sont pas pris en charge".to_owned(),
        });
    }
    let ssh_config = Arc::new(russh::server::Config {
        keys: keys,
        preferred,
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        max_auth_attempts: usize::try_from(limits.max_authentication_attempts)
            .unwrap_or(usize::MAX),
        inactivity_timeout: inactivity_timeout_russh(matches!(&mode, ModeSsh::Netconf(_)), limits),
        ..Default::default()
    });
    let tracked = Arc::new(SessionTracking::default());
    let server_registry = registry.clone();
    let mut server = InternalServer {
        auth: authenticator,
        mode,
        registry,
        limits: limits.clone(),
        user_keys: config.algorithms.user_keys.clone(),
        connections: Arc::new(ConnectionCounter::default()),
        tracked: tracked.clone(),
    };
    let handshake_timeout = limits.handshake_timeout;
    let task = tokio::spawn(async move {
        loop {
            let (socket, address) = match listener.accept().await {
                Ok(connection) => connection,
                Err(error) => {
                    tracing::warn!(%error, "échec d'acceptation sur le serveur SSH; nouvelle tentative");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            if let Err(error) = socket.set_nodelay(true) {
                tracing::warn!(%error, %address, "impossible d'activer TCP_NODELAY; connexion ignorée");
                continue;
            }
            let acceptance = tokio::time::Instant::now();
            let config = ssh_config.clone();
            let handler = server.new_client(Some(address));
            if !handler.admitted_connection {
                drop(handler);
                drop(socket);
                continue;
            }
            let authentication = handler.auth_terminated.subscribe();
            let timeout = handshake_timeout;
            tokio::spawn(async move {
                let deadline = deadline_handshake(acceptance, timeout);
                let countdown = async move {
                    if let Some(deadline) = deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                tokio::pin!(countdown);
                let session = tokio::select! {
                    outcome = russh::server::run_stream(config, socket, handler) => match outcome {
                        Ok(session) => session,
                        Err(_) => return,
                    },
                    _ = &mut countdown => return,
                };
                let handle = session.handle();
                tokio::pin!(session);
                let mut waiting_authentication_rx = authentication.clone();
                let waiting_authentication = async move {
                    loop {
                        if *waiting_authentication_rx.borrow_and_update() {
                            return;
                        }
                        if waiting_authentication_rx.changed().await.is_err() {
                            return;
                        }
                    }
                };
                tokio::pin!(waiting_authentication);
                tokio::select! {
                    _ = &mut session => {},
                    _ = &mut waiting_authentication => { let _ = session.await; },
                    _ = &mut countdown => {
                        if !*authentication.borrow() {
                            let _ = handle.disconnect(
                                russh::Disconnect::ByApplication,
                                "délai de poignée de main dépassé".to_owned(),
                                String::new(),
                            ).await;
                        }
                        let _ = session.await;
                    }
                }
            });
        }
    });
    Ok(SshServer {
        address,
        task,
        registry: server_registry,
        tracked,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        ConnectionCounter, FutureRpc, Hello, InfoSession, FrameReader, RpcResponse,
        RpcResponseResult, HELLO_SIZE_MAX, RpcProcessing, VersionBase, parse_document,
        parse_hello, find_hello_end, build_server_hello, must_close_after_error,
        must_process_rpc, deadline_handshake, write_frame, rpc_version_label,
        finalize_session, normalize_address, new_activity, authorized_response_size,
        rpc_response_result, authorized_hello_size, truncate_message_id, negotiated_version,
    };
    use crate::errors::{NorthError, ErrorLabel};
    use crate::tls::{Identity, ListenerLimits, Method, Listener, SessionRegistry};
    use nos_store::engine::Timestamp;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::SystemTime;

    struct AuthSshTest;

    impl crate::tls::Authenticator for AuthSshTest {
        fn verify_password(
            &self,
            name: &str,
            password: &str,
            address: IpAddr,
            listener: Listener,
        ) -> Result<Identity, NorthError> {
            if name == "alice" && password == "secret" {
                Ok(Identity::new_value(name, Method::Password, address, listener))
            } else {
                Err(NorthError::Authentication {
                    reason: "refusée".to_owned(),
                })
            }
        }

        fn verify_public_key(
            &self,
            _name: &str,
            _openssh_key: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "refusée".to_owned(),
            })
        }

        fn identity_from_certificate(
            &self,
            _der: &[u8],
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "refusée".to_owned(),
            })
        }
    }

    struct RpcSshTest;

    impl RpcProcessing for RpcSshTest {
        fn process_rpc<'a>(&'a self, _rpc: &'a [u8], _session: &'a InfoSession) -> FutureRpc<'a> {
            Box::pin(async {
                RpcResponse {
                    xml: b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><ok/></rpc-reply>".to_vec(),
                    close_session: false,
                }
            })
        }

        fn session_closed<'a>(
            &'a self,
            _session: &'a InfoSession,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async {})
        }
    }

    struct RpcCounterCleanup(Arc<std::sync::atomic::AtomicUsize>);

    impl RpcProcessing for RpcCounterCleanup {
        fn process_rpc<'a>(&'a self, _rpc: &'a [u8], _session: &'a InfoSession) -> FutureRpc<'a> {
            Box::pin(async {
                RpcResponse {
                    xml: b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><ok/></rpc-reply>".to_vec(),
                    close_session: false,
                }
            })
        }

        fn session_closed<'a>(
            &'a self,
            _session: &'a InfoSession,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                self.0.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            })
        }
    }

    struct SessionCliSshTest;

    impl super::SessionBytes for SessionCliSshTest {
        fn opening(&mut self) -> Vec<u8> {
            b"cli> ".to_vec()
        }

        fn resize(&mut self, _terminal: &super::TerminalParameters) {}

        fn receive<'a>(
            &'a mut self,
            _bytes: &'a [u8],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = super::SessionOutput> + Send + 'a>>
        {
            Box::pin(async {
                super::SessionOutput {
                    bytes: Vec::new(),
                    close: false,
                }
            })
        }
    }

    struct TestSshCliFactory {
        lock: Arc<std::sync::atomic::AtomicBool>,
        freed: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl super::CliSessionFactory for TestSshCliFactory {
        fn open(
            &self,
            _info: InfoSession,
            _terminal: super::TerminalParameters,
        ) -> Box<dyn super::SessionBytes> {
            self.lock
                .store(true, std::sync::atomic::Ordering::Release);
            Box::new(SessionCliSshTest)
        }

        fn session_closed<'a>(
            &'a self,
            _session: &'a InfoSession,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                self.lock
                    .store(false, std::sync::atomic::Ordering::Release);
                self.freed
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            })
        }
    }

    struct SshClientTest;

    impl russh::client::Handler for SshClientTest {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    fn test_host_key() -> (PathBuf, russh::keys::PrivateKey) {
        use russh::keys::ssh_key::LineEnding;
        use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};

        let seed = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos().to_le_bytes())
            .unwrap_or([0; 16]);
        let mut seed_buffer = [0u8; 32];
        seed_buffer[..16].copy_from_slice(&seed);
        seed_buffer[16..].copy_from_slice(&seed);
        let key = russh::keys::PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&seed_buffer)),
            "",
        )
        .unwrap_or_else(|error| panic!("clé SSH de test: {error}"));
        let path =
            std::env::temp_dir().join(format!("wp415-{}-{}.key", std::process::id(), seed_buffer[0]));
        let pem = key
            .to_openssh(LineEnding::LF)
            .unwrap_or_else(|error| panic!("encodage de la clé SSH de test: {error}"));
        std::fs::write(&path, pem.as_bytes())
            .unwrap_or_else(|error| panic!("écriture de la clé SSH de test: {error}"));
        (path, key)
    }

    async fn server_ssh_test(
        limits: ListenerLimits,
    ) -> (super::SshServer, Arc<SessionRegistry>, PathBuf) {
        server_ssh_test_with_processing(limits, Arc::new(RpcSshTest)).await
    }

    async fn server_ssh_test_with_processing(
        limits: ListenerLimits,
        processing: Arc<dyn RpcProcessing>,
    ) -> (super::SshServer, Arc<SessionRegistry>, PathBuf) {
        let (path, _) = test_host_key();
        let mut config = super::ConfigSsh::new_value(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            vec![super::HostKey {
                algorithm: "ssh-ed25519".to_owned(),
                path: path.clone(),
            }],
        );
        config.algorithms = super::SshAlgorithms::by_default()
            .restrict(None, None, Some(&["ssh-ed25519".to_owned()]), None)
            .unwrap_or_else(|error| panic!("algorithmes SSH de test: {error}"));
        let registry = Arc::new(SessionRegistry::new(&limits));
        let server = super::start_ssh_server(
            &config,
            Arc::new(AuthSshTest),
            super::Subsystem::Netconf(processing),
            registry.clone(),
            &limits,
        )
        .await
        .unwrap_or_else(|error| panic!("démarrage SSH de test: {error}"));
        (server, registry, path)
    }

    async fn server_cli_ssh_test(
        limits: ListenerLimits,
        lock: Arc<std::sync::atomic::AtomicBool>,
        freed: Arc<std::sync::atomic::AtomicUsize>,
    ) -> (super::SshServer, Arc<SessionRegistry>, PathBuf) {
        let (path, _) = test_host_key();
        let mut config = super::ConfigSsh::new_value(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            vec![super::HostKey {
                algorithm: "ssh-ed25519".to_owned(),
                path: path.clone(),
            }],
        );
        config.algorithms = super::SshAlgorithms::by_default()
            .restrict(None, None, Some(&["ssh-ed25519".to_owned()]), None)
            .unwrap_or_else(|error| panic!("algorithmes SSH de test: {error}"));
        let registry = Arc::new(SessionRegistry::new(&limits));
        let factory = Arc::new(TestSshCliFactory { lock, freed });
        let server = super::start_ssh_server(
            &config,
            Arc::new(AuthSshTest),
            super::Subsystem::Cli(factory),
            registry.clone(),
            &limits,
        )
        .await
        .unwrap_or_else(|error| panic!("démarrage SSH CLI de test: {error}"));
        (server, registry, path)
    }

    async fn client_ssh_test(port: u16) -> russh::client::Handle<SshClientTest> {
        let config = Arc::new(russh::client::Config::default());
        let mut handle = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            russh::client::connect(config, ("127.0.0.1", port), SshClientTest),
        )
        .await
        .unwrap_or_else(|_| panic!("délai de connexion SSH de test"))
        .unwrap_or_else(|error| panic!("connexion SSH de test: {error}"));
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            handle.authenticate_password("alice", "secret"),
        )
        .await
        .unwrap_or_else(|_| panic!("délai d'authentification SSH de test"))
        .unwrap_or_else(|error| panic!("authentification SSH de test: {error}"));
        assert!(outcome.success());
        handle
    }

    async fn open_netconf_test(handle: &russh::client::Handle<SshClientTest>) {
        let channel = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            handle.channel_open_session(),
        )
        .await
        .unwrap_or_else(|_| panic!("délai d'ouverture du canal SSH de test"))
        .unwrap_or_else(|error| panic!("ouverture du canal SSH de test: {error}"));
        channel
            .request_subsystem(true, "netconf")
            .await
            .unwrap_or_else(|error| panic!("demande du sous-système de test: {error}"));
    }

    // exigence: RFC6242-6-MUST-2
    #[tokio::test]
    async fn client_silent_is_cut_at_deadline_despite_keepalive_ssh() {
        let limits = ListenerLimits {
            handshake_timeout: std::time::Duration::from_millis(300),
            ..ListenerLimits::default()
        };
        let (server, registry, path) = server_ssh_test(limits).await;
        let connection = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            russh::client::connect(
                Arc::new(russh::client::Config::default()),
                server.local_address(),
                SshClientTest,
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("délai de négociation SSH de test"))
        .unwrap_or_else(|error| panic!("négociation SSH de test: {error}"));
        let handle = connection;
        let end = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::time::Instant::now() < end && !handle.is_closed() {
            let _ = handle.send_keepalive(false).await;
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        }
        assert!(
            handle.is_closed(),
            "la poignée de main a résisté aux keepalive"
        );
        assert_eq!(registry.count(), 0);
        server.stop().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn close_session_forbids_new_channel_on_ssh_connection() {
        use russh::ChannelMsg;

        let (server, registry, path) = server_ssh_test(ListenerLimits::default()).await;
        let handle = client_ssh_test(server.local_address().port()).await;
        let mut channel = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            handle.channel_open_session(),
        )
        .await
        .unwrap_or_else(|_| panic!("délai d'ouverture du canal de test"))
        .unwrap_or_else(|error| panic!("ouverture du canal de test: {error}"));
        channel
            .request_subsystem(true, "netconf")
            .await
            .unwrap_or_else(|error| panic!("demande du sous-système NETCONF: {error}"));

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline && registry.count() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(registry.count(), 1, "le canal initial ouvre une session");
        channel
            .data_bytes(
                b"<rpc message-id=\"1\" xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><close-session/></rpc>]]>]]>"
                    .to_vec(),
            )
            .await
            .unwrap_or_else(|error| panic!("envoi de close-session: {error}"));

        let channel_closed = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while let Some(message) = channel.wait().await {
                if matches!(message, ChannelMsg::Close) {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or_else(|_| panic!("délai de fermeture du canal NETCONF"));
        assert!(channel_closed, "close-session ferme le canal original");
        assert_eq!(registry.count(), 0, "close-session retire la session");

        let new_channel = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            handle.channel_open_session(),
        )
        .await
        .unwrap_or_else(|_| panic!("délai du refus de nouveau canal"));
        assert!(
            new_channel.is_err(),
            "la connexion SSH est définitivement fermée"
        );
        assert_eq!(
            registry.count(),
            0,
            "aucune session fantôme n'est inscrite"
        );
        server.stop().await;
        let _ = std::fs::remove_file(path);
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test]
    async fn session_netconf_inactive_without_limit_is_not_cut() {
        let limits = ListenerLimits {
            inactivity_netconf: None,
            ..ListenerLimits::default()
        };
        let (server, registry, path) = server_ssh_test(limits).await;
        let handle = client_ssh_test(server.local_address().port()).await;
        open_netconf_test(&handle).await;
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        assert_eq!(registry.count(), 1);
        assert!(!handle.is_closed());
        server.stop().await;
        let _ = std::fs::remove_file(path);
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test]
    async fn stop_close_ssh_session_and_wait_cleanup() {
        let cleanups = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let processing: Arc<dyn RpcProcessing> = Arc::new(RpcCounterCleanup(cleanups.clone()));
        let (server, registry, path) =
            server_ssh_test_with_processing(ListenerLimits::default(), processing).await;
        let handle = client_ssh_test(server.local_address().port()).await;
        open_netconf_test(&handle).await;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline && registry.count() == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(
            registry.count(),
            1,
            "la session SSH NETCONF doit être ouverte"
        );

        server.stop().await;

        assert_eq!(cleanups.load(std::sync::atomic::Ordering::Acquire), 1);
        assert_eq!(registry.count(), 0);
        let _ = std::fs::remove_file(path);
    }

    // exigence: RFC6242-6-MUST-2
    #[tokio::test]
    async fn connection_over_limit_closed_before_ssh_banner() {
        let limits = ListenerLimits {
            max_unauthenticated_connections: 0,
            ..ListenerLimits::default()
        };
        let (server, _registry, path) = server_ssh_test(limits).await;
        let mut socket = tokio::net::TcpStream::connect(server.local_address())
            .await
            .unwrap_or_else(|error| panic!("connexion TCP de test: {error}"));
        let mut bytes = [0u8; 1];
        let consumed_all = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::io::AsyncReadExt::read(&mut socket, &mut bytes),
        )
        .await
        .unwrap_or_else(|_| panic!("la connexion hors limite n'a pas été fermée"))
        .unwrap_or_else(|error| panic!("lecture du socket de test: {error}"));
        assert_eq!(consumed_all, 0, "le serveur a émis une bannière SSH sans admission");
        server.stop().await;
        let _ = std::fs::remove_file(path);
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test]
    async fn closing_kills_cli_ssh_session_releases_lock() {
        let lock = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let freed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (server, registry, path) =
            server_cli_ssh_test(ListenerLimits::default(), lock.clone(), freed.clone()).await;
        let handle = client_ssh_test(server.local_address().port()).await;
        let mut channel = handle
            .channel_open_session()
            .await
            .unwrap_or_else(|error| panic!("ouverture du canal CLI: {error}"));
        channel
            .request_pty(true, "xterm", 80, 24, 0, 0, &[])
            .await
            .unwrap_or_else(|error| panic!("demande du terminal CLI: {error}"));
        channel
            .request_shell(true)
            .await
            .unwrap_or_else(|error| panic!("demande du shell CLI: {error}"));
        let confirmation = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                match channel.wait().await {
                    Some(russh::ChannelMsg::Success) => break true,
                    Some(russh::ChannelMsg::Failure | russh::ChannelMsg::Close) | None => {
                        break false;
                    }
                    _ => {}
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("délai de confirmation du shell CLI"));
        assert!(confirmation, "le serveur n'a pas accepté le shell CLI");
        assert!(lock.load(std::sync::atomic::Ordering::Acquire));
        let session_cli = registry
            .list_entries()
            .into_iter()
            .find(|session| session.identity.listener == Listener::Cli)
            .unwrap_or_else(|| panic!("session CLI absente du registre"));
        let administrator = Identity::new_value(
            "bob",
            Method::Password,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Listener::Netconf,
        );
        registry
            .request_close(session_cli.id, &administrator)
            .unwrap_or_else(|error| panic!("demande de fermeture CLI: {error}"));
        let end = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < end && registry.count() != 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(registry.count(), 0);
        assert!(!lock.load(std::sync::atomic::Ordering::Acquire));
        assert_eq!(freed.load(std::sync::atomic::Ordering::Acquire), 1);
        server.stop().await;
        let _ = std::fs::remove_file(path);
    }

    // exigence: RFC6241-3-MUST-2
    #[tokio::test]
    async fn window_ssh_null_and_rpc_in_loop_keep_queue_bounded() {
        let limits = ListenerLimits {
            message_max_size: 1024,
            ..ListenerLimits::default()
        };
        let (server, registry, path) = server_ssh_test(limits).await;
        let configuration = Arc::new(russh::client::Config {
            window_size: 0,
            ..Default::default()
        });
        let mut handle = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            russh::client::connect(configuration, server.local_address(), SshClientTest),
        )
        .await
        .unwrap_or_else(|_| panic!("délai de connexion avec fenêtre nulle"))
        .unwrap_or_else(|error| panic!("connexion avec fenêtre nulle: {error}"));
        let auth = handle
            .authenticate_password("alice", "secret")
            .await
            .unwrap_or_else(|error| panic!("authentification avec fenêtre nulle: {error}"));
        assert!(auth.success());
        let channel = handle
            .channel_open_session()
            .await
            .unwrap_or_else(|error| panic!("ouverture du canal à fenêtre nulle: {error}"));
        channel
            .request_subsystem(true, "netconf")
            .await
            .unwrap_or_else(|error| panic!("sous-système à fenêtre nulle: {error}"));
        let hello = b"<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>]]>]]>";
        channel
            .data(&hello[..])
            .await
            .unwrap_or_else(|error| panic!("envoi du hello à fenêtre nulle: {error}"));
        let rpc_malformed =
            b"<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><]]>]]>";
        for _ in 0..4096 {
            if let Err(error) = channel.data(&rpc_malformed[..]).await {
                panic!("le client SSH n'a pas pu émettre le flux borné: {error}");
            }
        }
        assert_eq!(registry.count(), 1);
        channel
            .close()
            .await
            .unwrap_or_else(|error| panic!("fermeture du canal à fenêtre nulle: {error}"));
        let end = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while tokio::time::Instant::now() < end && registry.count() != 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(registry.count(), 0);
        server.stop().await;
        let _ = std::fs::remove_file(path);
    }

    struct VerifiedCleanup {
        registry: Arc<SessionRegistry>,
        session_absent: std::sync::atomic::AtomicBool,
    }

    impl RpcProcessing for VerifiedCleanup {
        fn process_rpc<'a>(&'a self, _rpc: &'a [u8], _session: &'a InfoSession) -> FutureRpc<'a> {
            Box::pin(async {
                RpcResponse {
                    xml: Vec::new(),
                    close_session: false,
                }
            })
        }

        fn session_closed<'a>(
            &'a self,
            session: &'a InfoSession,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                self.session_absent.store(
                    self.registry.count() == 0 && self.registry.list_entries().is_empty(),
                    std::sync::atomic::Ordering::Release,
                );
                assert_ne!(session.id, 0);
            })
        }
    }

    struct SessionCliTest;

    impl super::SessionBytes for SessionCliTest {
        fn opening(&mut self) -> Vec<u8> {
            Vec::new()
        }

        fn resize(&mut self, _terminal: &super::TerminalParameters) {}

        fn receive<'a>(
            &'a mut self,
            _bytes: &'a [u8],
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = super::SessionOutput> + Send + 'a>>
        {
            Box::pin(async {
                super::SessionOutput {
                    bytes: Vec::new(),
                    close: false,
                }
            })
        }
    }

    struct TestCliFactory(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl super::CliSessionFactory for TestCliFactory {
        fn open(
            &self,
            _info: InfoSession,
            _terminal: super::TerminalParameters,
        ) -> Box<dyn super::SessionBytes> {
            Box::new(SessionCliTest)
        }

        fn session_closed<'a>(
            &'a self,
            _session: &'a InfoSession,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                self.0.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            })
        }
    }

    struct SuspendedCleanup {
        start: std::sync::atomic::AtomicBool,
    }

    impl RpcProcessing for SuspendedCleanup {
        fn process_rpc<'a>(&'a self, _rpc: &'a [u8], _session: &'a InfoSession) -> FutureRpc<'a> {
            Box::pin(async {
                RpcResponse {
                    xml: Vec::new(),
                    close_session: false,
                }
            })
        }

        fn session_closed<'a>(
            &'a self,
            _session: &'a InfoSession,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                self.start.store(true, std::sync::atomic::Ordering::Release);
                tokio::time::sleep(std::time::Duration::from_secs(6)).await;
            })
        }
    }

    #[test]
    fn hello_server_encodes_capabilities_and_identifier() {
        let xml = build_server_hello(&["urn:example:capability?a=1&b=2".to_owned()], 9);
        assert!(xml.contains("a=1&amp;b=2"));
        assert!(xml.contains("<session-id>9</session-id>"));
    }

    #[test]
    fn hello_client_rejects_doctype_and_identifier() {
        let with_id = b"<hello><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>x</session-id></hello>";
        let with_doctype = b"<!DOCTYPE hello><hello><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>";
        assert!(parse_hello(with_id).is_err());
        assert!(matches!(
            parse_hello(with_doctype),
            Err(NorthError::Protocol {
                label: ErrorLabel::MalformedMessage,
                ..
            })
        ));
    }

    #[test]
    fn reader_preserves_rpc_after_hello_and_bounds_chunks() {
        let mut reader = FrameReader::new(VersionBase::V1_0, 8);
        let hello = reader
            .feed(b"<hello/>]]>]]>\n#6\n<rpc/>")
            .unwrap_or_default();
        assert_eq!(hello, vec![b"<hello/>".to_vec()]);
        reader.change_version(VersionBase::V1_1);
        assert_eq!(
            reader.feed(b"\n##\n").ok(),
            Some(vec![b"<rpc/>".to_vec()])
        );
        let too_huge = write_frame(VersionBase::V1_1, b"123456789");
        let mut small = FrameReader::new(VersionBase::V1_1, 8);
        assert!(matches!(
            small.feed(&too_huge),
            Err(NorthError::Protocol {
                label: ErrorLabel::TooBig,
                ..
            })
        ));
    }

    #[test]
    fn negotiated_version_requires_base_11_on_both_sides() {
        let client = Hello {
            capabilities: vec!["urn:ietf:params:netconf:base:1.1".to_owned()],
            id_session: None,
        };
        assert_eq!(
            negotiated_version(&client, &["urn:ietf:params:netconf:base:1.0".to_owned()]),
            VersionBase::V1_0
        );
        assert_eq!(
            negotiated_version(&client, &["urn:ietf:params:netconf:base:1.1".to_owned()]),
            VersionBase::V1_1
        );
    }

    #[test]
    fn measure_frame_reader_at_maximum_size() {
        use std::time::Instant;

        let limit = 16 * 1024 * 1024;
        let closing = b"</get-config></rpc>";
        let mut message =
            b"<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><get-config>"
                .to_vec();
        for id in 0..500_000u32 {
            let element =
                format!("<interface name=\"xe-{id}\"><enabled>true</enabled></interface>");
            if message
                .len()
                .saturating_add(element.len())
                .saturating_add(closing.len())
                > limit
            {
                break;
            }
            message.extend_from_slice(element.as_bytes());
        }
        message.resize(limit - closing.len(), b' ');
        message.extend_from_slice(closing);
        assert_eq!(message.len(), limit);
        let flow = write_frame(VersionBase::V1_1, &message);

        for passage in 1..=2 {
            let mut reader = FrameReader::new(VersionBase::V1_1, limit);
            let start = Instant::now();
            let outcome = reader.feed(&flow);
            let duration = start.elapsed();
            assert!(outcome.is_ok_and(|messages| messages.len() == 1 && messages[0] == message));
            println!("MESURE lecteur NETCONF 16 Mio, passage {passage}: {duration:?}");
        }
    }

    // exigence: RFC6241-2.1-MUST-2
    #[test]
    fn signal_registry_close_observable() {
        let limits = ListenerLimits::default();
        let registry = SessionRegistry::new(&limits);
        let identity = Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Listener::Netconf,
        );
        let session = registry
            .open(&identity, Timestamp(0))
            .expect("session disponible");
        let mut closing = session.closing;
        registry.close(session.info.id);
        assert!(*closing.borrow_and_update());
        assert_eq!(registry.count(), 0);
    }

    // exigence: RFC6242-6-MUST-2
    #[test]
    fn admission_bounds_global_connections_and_per_address() {
        let limits = ListenerLimits {
            max_unauthenticated_connections: 1,
            max_connections_per_address: 1,
            ..ListenerLimits::default()
        };
        let counters = ConnectionCounter::default();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(counters.admit(ip, &limits));
        assert!(!counters.admit(ip, &limits));
        counters.remove(ip, true);
        assert!(counters.admit(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), &limits));
    }

    // exigence: RFC6241-8.1-MUST-1
    #[test]
    fn hello_limit_is_64_kio() {
        let maximum = HELLO_SIZE_MAX;
        assert!(authorized_hello_size(0, maximum));
        assert!(authorized_hello_size(maximum - 1, 1));
        assert!(!authorized_hello_size(maximum, 1));
    }

    // exigence: RFC6241-4.5-MUST-2
    #[test]
    fn response_not_read_cannot_be_queued_outside_window() {
        let id = "'".repeat(16 * 1024 * 1024);
        let response = super::SessionSshNetconf::error_response(
            ErrorLabel::MalformedMessage,
            "entrée invalide",
            Some(&id),
        );
        assert!(response.len() < 4096);
        assert!(authorized_response_size(response.len(), 4096));
        assert!(!authorized_response_size(response.len(), response.len() - 1));
        assert_eq!(truncate_message_id(&id).len(), 256);
    }

    // exigence: RFC6241-2.1-MUST-2
    #[test]
    fn closing_atomic_is_idempotent() {
        let limits = ListenerLimits::default();
        let registry = SessionRegistry::new(&limits);
        let identity = Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Listener::Netconf,
        );
        let session = registry
            .open(&identity, Timestamp(0))
            .expect("session disponible");
        registry.close(session.info.id);
        registry.close(session.info.id);
        assert_eq!(registry.count(), 0);
        assert!(*session.closing.borrow());
    }

    // exigence: RFC6241-8.1-MUST-1
    #[test]
    fn search_incremental_resumes_on_last_five_bytes() {
        let mut position = 0;
        assert_eq!(find_hello_end(b"<hello>]]", &mut position), None);
        assert_eq!(position, 9);
        assert_eq!(find_hello_end(b"<hello>]]>]]>", &mut position), Some(7));
    }

    // exigence: RFC6241-3.1-MUST-1
    #[test]
    fn capability_hello_is_unentitled_and_compared_exactly() {
        let hello = br#"<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:a&amp;b</capability><capability>urn:ietf:params:netconf:base:1.0x</capability><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>"#;
        let analysis = parse_hello(hello).expect("hello valide");
        assert_eq!(analysis.capabilities[0], "urn:a&b");
        assert_eq!(analysis.capabilities.len(), 3);
        assert!(analysis.announcement("urn:ietf:params:netconf:base:1.0"));
        let prefixed = br#"<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0x</capability></capabilities></hello>"#;
        assert!(parse_hello(prefixed).is_err());
    }

    // exigence: RFC6241-3-MUST-1
    #[test]
    fn parse_document_requires_name_namespace_and_no_external_text() {
        let good = b"<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"/>";
        let bogus_ns = b"<rpc xmlns=\"urn:wrong\"/>";
        let external_text = b"hors<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"/>";
        assert!(parse_document(good, "rpc").is_ok());
        assert!(parse_document(bogus_ns, "rpc").is_err());
        assert!(parse_document(external_text, "rpc").is_err());
    }

    // exigence: RFC6241-3-MUST-2
    #[test]
    fn rpc_error_is_counted_per_xml_element_not_per_substring() {
        let error = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><rpc-error/></rpc-reply>";
        let ok = b"<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><ok/></rpc-reply>";
        assert_eq!(rpc_response_result(error), RpcResponseResult::RpcError);
        assert_eq!(rpc_response_result(ok), RpcResponseResult::Response);
    }

    // exigence: RFC6242-4.2-MUST-2
    #[test]
    fn message_1_1_empty_is_refused_and_size_bounded() {
        let mut reader = FrameReader::new(VersionBase::V1_1, 16);
        assert!(matches!(
            reader.feed(b"\n##\n"),
            Err(NorthError::Protocol {
                label: ErrorLabel::MalformedMessage,
                ..
            })
        ));
        let mut reader = FrameReader::new(VersionBase::V1_1, 4);
        assert!(matches!(
            reader.feed(b"\n#5\n12345\n##\n"),
            Err(NorthError::Protocol {
                label: ErrorLabel::TooBig,
                ..
            })
        ));
    }

    // exigence: RFC6241-2.1-MUST-2
    #[test]
    fn counter_address_is_released_at_authenticated_outage() {
        let limits = ListenerLimits::default();
        let counters = ConnectionCounter::default();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(counters.admit(ip, &limits));
        counters.authenticate();
        counters.remove(ip, false);
        assert_eq!(
            counters
                .state
                .lock()
                .map(|e| e.1.len())
                .unwrap_or(usize::MAX),
            0
        );
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test]
    async fn registry_removes_before_closed_session_and_bounded_cleanup() {
        let registry = Arc::new(SessionRegistry::new(&ListenerLimits::default()));
        let identity = Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Listener::Netconf,
        );
        let session = registry
            .open(&identity, Timestamp(1))
            .expect("session disponible");
        let processing = Arc::new(VerifiedCleanup {
            registry: registry.clone(),
            session_absent: std::sync::atomic::AtomicBool::new(false),
        });

        finalize_session(
            &registry,
            Some(processing.clone()),
            &session.info,
            &super::SessionTracking::default(),
        )
        .await;

        assert_eq!(registry.count(), 0);
        assert!(
            processing
                .session_absent
                .load(std::sync::atomic::Ordering::Acquire)
        );
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test]
    async fn finalize_waits_for_full_end_of_cleanup() {
        let registry = Arc::new(SessionRegistry::new(&ListenerLimits::default()));
        let identity = Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Listener::Netconf,
        );
        let session = registry
            .open(&identity, Timestamp(2))
            .expect("session disponible");
        let processing = Arc::new(SuspendedCleanup {
            start: std::sync::atomic::AtomicBool::new(false),
        });
        let end = tokio::spawn({
            let registry = registry.clone();
            let processing = processing.clone();
            let info = session.info.clone();
            async move {
                finalize_session(
                    &registry,
                    Some(processing),
                    &info,
                    &super::SessionTracking::default(),
                )
                .await
            }
        });
        tokio::task::yield_now().await;
        assert!(processing.start.load(std::sync::atomic::Ordering::Acquire));
        assert!(!end.is_finished());
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(8), end)
                .await
                .is_ok_and(|outcome| outcome.is_ok())
        );
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test]
    async fn finalize_session_cli_calls_cleanup_hook() {
        let registry = Arc::new(SessionRegistry::new(&ListenerLimits::default()));
        let identity = Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Listener::Cli,
        );
        let session = registry
            .open(&identity, Timestamp(3))
            .expect("session disponible");
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let factory: Arc<dyn super::CliSessionFactory> =
            Arc::new(TestCliFactory(calls.clone()));
        let processing: Arc<dyn RpcProcessing> = Arc::new(super::CliFactoryCleanup(factory));
        finalize_session(
            &registry,
            Some(processing),
            &session.info,
            &super::SessionTracking::default(),
        )
        .await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::Acquire), 1);
        assert_eq!(registry.count(), 0);
    }

    // exigence: RFC6242-6-MUST-2
    #[test]
    fn handle_main_with_absolute_deadline_and_optional_inactivity() {
        let start = tokio::time::Instant::now();
        let timeout = std::time::Duration::from_secs(30);
        assert_eq!(
            deadline_handshake(start, timeout),
            start.checked_add(timeout)
        );
        let limits = ListenerLimits::default();
        assert_eq!(super::inactivity_timeout_russh(true, &limits), None);
        assert_eq!(super::inactivity_timeout_russh(false, &limits), None);
    }

    // exigence: RFC6241-2.1-MUST-2
    #[test]
    fn recent_activity_resets_after_rpc_lock_wait() {
        let (emitter, mut receiver) = tokio::sync::watch::channel(());
        assert!(!new_activity(&mut receiver));
        emitter.send_replace(());
        assert!(new_activity(&mut receiver));
        assert!(!new_activity(&mut receiver));
    }

    // exigence: RFC6242-6-MUST-2
    #[test]
    fn adresse_mappée_ipv4_et_prefixe_ipv6_partagent_le_compteur() {
        let mapped: IpAddr = "::ffff:192.0.2.9"
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(
            normalize_address(mapped),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))
        );
        let left = IpAddr::V6(
            "2001:db8:1:2::1"
                .parse::<Ipv6Addr>()
                .unwrap_or(Ipv6Addr::UNSPECIFIED),
        );
        let right = IpAddr::V6(
            "2001:db8:1:2:ffff::9"
                .parse::<Ipv6Addr>()
                .unwrap_or(Ipv6Addr::UNSPECIFIED),
        );
        assert_eq!(normalize_address(left), normalize_address(right));
    }

    // exigence: RFC6241-4.5-MUST-2
    #[test]
    fn rpc_next_waits_for_ssh_response_drain() {
        assert!(!must_process_rpc(true));
        assert!(must_process_rpc(false));
        assert!(authorized_response_size(4096, 4096));
        assert!(!authorized_response_size(4097, 4096));
    }

    // exigence: RFC6241-4.1-MUST-2
    #[test]
    fn rpc_without_message_id_is_recoverable_malformed_message_closed() {
        let without_id = b"<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"/>";
        let malformed = b"<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><";
        assert!(matches!(
            super::SessionSshNetconf::validate_rpc(without_id),
            Err((ErrorLabel::MissingAttribute, _, _))
        ));
        let Err((label, _, _)) = super::SessionSshNetconf::validate_rpc(malformed) else {
            panic!("XML mal formé accepté")
        };
        assert_eq!(label, ErrorLabel::MalformedMessage);
        assert!(!must_close_after_error(ErrorLabel::MissingAttribute));
        assert!(must_close_after_error(ErrorLabel::MalformedMessage));
        assert_eq!(
            rpc_version_label(ErrorLabel::MalformedMessage, VersionBase::V1_0),
            ErrorLabel::OperationFailed
        );
        assert_eq!(
            rpc_version_label(ErrorLabel::MalformedMessage, VersionBase::V1_1),
            ErrorLabel::MalformedMessage
        );
    }

    // exigence: RFC6242-4.3-MUST-1
    #[test]
    fn delimiter_1_0_search_after_consumed_delimiter() {
        let mut reader = FrameReader::new(VersionBase::V1_0, 128);
        assert_eq!(
            reader.feed(b"<rpc/>]]>]]>]]>").ok(),
            Some(vec![b"<rpc/>".to_vec()])
        );
        assert_eq!(reader.feed(b"]]>").ok(), Some(vec![Vec::new()]));
    }

    // exigence: NSO-NB-NCCAPA-09
    #[test]
    fn hello_lit_cdata_et_refuse_attributs_dupliqués() {
        let cdata = b"<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability><![CDATA[urn:ietf:params:netconf:base:1.0]]></capability></capabilities></hello>";
        assert!(parse_hello(cdata).is_ok(), "{:?}", parse_hello(cdata));
        let duplicate = b"<hello a=\"1\" a=\"2\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>";
        assert!(matches!(
            parse_hello(duplicate),
            Err(NorthError::Protocol {
                label: ErrorLabel::MalformedMessage,
                ..
            })
        ));
    }
}
