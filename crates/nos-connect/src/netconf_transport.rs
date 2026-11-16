//! Transport NETCONF sur SSH (RFC 6242) : découpage des messages, session SSH, secrets.
//!
//! Ce module ne connaît pas le contenu des messages NETCONF (c'est le rôle de
//! `netconf_client`). Il fait trois choses :
//!
//! 1. **Découper** un flux d'octets en messages complets, selon les deux mécanismes de la
//!    RFC 6242 §4 : fin de message `]]>]]>` (NETCONF 1.0, et pour les `<hello>`) et morceaux
//!    `\n#<size>\n…\n##\n` (NETCONF 1.1). [`FrameDecoder`] et [`encode_frame`] n'ont **aucune
//!    entrée-sortie** : ils se testent et se fuzzent sans réseau.
//! 2. **Ouvrir** une session SSH (`russh`) vers le sous-système `netconf`, en vérifiant la clé
//!    d'hôte **avant** toute authentification (RFC 6242 §6) : [`TransportNetconf::connect_ssh`].
//! 3. **Envoyer et recevoir** des messages entiers avec des délais : [`TransportNetconf`],
//!    générique sur un flux `AsyncRead + AsyncWrite + Unpin + Send`, donc utilisable avec un
//!    flux en mémoire (tests, simulateur).
//!
//! Aucun secret ne sort de ce module dans une erreur, un `Debug`, un `Display` ou une trace
//! `tracing` : voir [`Secret`].
//!
//! ```no_run
//! use nos_connect::netconf_transport::{
//!     Authentication, SshTarget, TransportTimeouts, Secret, TransportNetconf, HostVerification,
//! };
//! # async fn exemple() -> Result<(), nos_connect::errors::ConnectionError> {
//! let target = SshTarget::new_value(
//!     "198.51.100.7",
//!     "admin",
//!     Authentication::Password(Secret::from_env("NOS_MDP_EXEMPLE")?),
//!     HostVerification::Fingerprint("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned()),
//! );
//! let mut transport = TransportNetconf::connect_ssh(&target, TransportTimeouts::default()).await?;
//! transport.send(b"<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"/>").await?;
//! let _hello = transport.receive().await?;
//! transport.close().await?;
//! # Ok(()) }
//! ```

use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use russh::keys::{HashAlg, PublicKey, PublicKeyOrCertificate};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::errors::ConnectionError;

/// Port NETCONF sur SSH assigné par l'IANA (RFC 6242 §3), valeur par défaut de [`SshTarget`].
pub const NETCONF_DEFAULT_PORT: u16 = 830;

/// Taille maximale par défaut d'un message : 256 Mio.
pub const DEFAULT_MESSAGE_LIMIT: usize = 256 * 1024 * 1024;

/// Séquence qui termine un message en mode [`FrameMode::EndOfMessage`] (RFC 6242 §4.3).
pub const END_OF_MESSAGE: &[u8] = b"]]>]]>";

/// Mécanisme de découpage des messages (RFC 6242 §4).
///
/// ```
/// use nos_connect::netconf_transport::FrameMode;
/// assert_ne!(FrameMode::EndOfMessage, FrameMode::Chunks);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameMode {
    /// Chaque message est suivi de `]]>]]>` (`base:1.0`). Aussi utilisé pour les deux `<hello>`
    /// quelle que soit la version négociée.
    EndOfMessage,
    /// Messages en morceaux : `\n#<size>\n<bytes>` répété, puis `\n##\n` (`base:1.1`). La
    /// taille va de 1 à 4294967295 et compte des **octets**.
    Chunks,
}

/// Découpeur de flux incrémental, sans entrée-sortie.
///
/// # Règles
///
/// - `push` reçoit des octets (autant qu'on veut, coupés n'importe où, même au milieu d'un
///   séparateur ou d'un en-tête de morceau) et rend les **messages complets** déjà reçus, sans
///   le découpage ; le reste est gardé pour l'appel suivant.
/// - Mode [`FrameMode::Chunks`] : en-tête `\n#` + 1 à 10 chiffres (sans zéro initial, valeur
///   de 1 à 4294967295) + `\n`. Fin de message `\n##\n` seulement après au moins un morceau.
///   Tout autre octet à ces places donne `InvalidFrame` : en particulier `]]>]]>` reçu à la
///   place d'un en-tête (un équipement resté en NETCONF 1.0), une taille de morceau `0`, un
///   zéro initial, plus de 10 chiffres, une valeur supérieure à 4294967295, un LF initial
///   manquant. Jamais un `panic!`. Dans la charge d'un morceau, `]]>]]>` est une donnée comme
///   une autre.
/// - Mode [`FrameMode::EndOfMessage`] : le message se termine au premier `]]>]]>`, même si le
///   séparateur est coupé entre deux appels. Les blancs (espace, tabulation, `\r`, `\n`) **entre**
///   deux messages, avant le début du suivant, sont ignorés. Un message vide (rien d'autre que
///   des blancs avant `]]>]]>`) donne `InvalidFrame`, de même qu'un message de morceaux sans
///   octet.
/// - **Limite de taille** (`with_limit`) : elle porte sur la **charge utile** d'un message,
///   sans séparateur ni en-têtes. Un message de `limit` octets est accepté, `limit + 1` octets
///   est refusé (`MessageTooBig { limit }`) dans les deux modes. En mode morceaux la taille
///   annoncée suffit à refuser (cumul des morceaux du message) : le décodeur ne réserve
///   **jamais** de mémoire d'après une taille annoncée (RFC 6242 §4.2 : pas de débordement).
/// - Après une erreur, le décodeur est **inutilisable** : tout appel suivant rend la même
///   catégorie d'erreur. Le transport ferme alors la session.
///
/// # Changement de mode
///
/// Après les deux `<hello>`, si les deux pairs annoncent `base:1.1`, on passe en
/// [`FrameMode::Chunks`] avec [`FrameDecoder::change_mode`], **entre deux messages**. Les
/// octets déjà reçus mais pas encore consommés sont relus dans le nouveau mode. Pour que ce
/// passage soit sûr même quand un seul paquet réseau contient le `<hello>` et le message
/// suivant, le transport utilise [`FrameDecoder::feed`] puis
/// [`FrameDecoder::next`] (un message à la fois) ; `push` rend tous les messages
/// complets du mode courant, à n'utiliser que quand le mode ne change plus.
///
/// ```no_run
/// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
/// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
/// let mut d = FrameDecoder::new(FrameMode::Chunks);
/// assert!(d.push(b"\n#4\n<rp")?.is_empty());
/// let messages = d.push(b"c/>\n##\n")?;
/// assert_eq!(messages, vec![b"<rpc/>".to_vec()]);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct FrameDecoder {
    mode: FrameMode,
    limit: usize,
    /// Octets reçus, pas encore analysés : `buffer[pos..]`.
    buffer: Vec<u8>,
    pos: usize,
    /// Mode fin de message : à partir de cet indice du tampon, le séparateur n'a pas été cherché.
    scan: usize,
    /// Mode fin de message : aucun octet du message en cours n'a encore été vu.
    message_start: bool,
    /// Mode morceaux : charge des morceaux déjà reçus du message en cours.
    current: Vec<u8>,
    state: ChunksState,
    /// `true` juste après qu'`next` a rendu un message, tant qu'aucun octet n'est ajouté.
    boundary: bool,
    error: Option<ConnectionError>,
}

/// État de l'analyse en mode morceaux.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunksState {
    /// En-tête attendu ; `first` vaut `true` tant qu'aucun morceau du message n'est arrivé.
    Header { first: bool },
    /// Charge d'un morceau : octets restant à lire.
    Load { remaining: u64 },
}

/// Taille maximale d'un en-tête de morceau (`\n#` + 10 chiffres + `\n`).
const HEADER_MAX: usize = 13;
/// Plus grande taille de morceau (RFC 6242 §4.2).
const CHUNK_MAX: u64 = 4_294_967_295;
/// Marge (séparateurs, blancs, en-têtes) acceptée au-delà de la limite par `feed`.
const BUFFER_MARGIN: usize = 64;
/// Taille des tranches avec lesquelles `push` alimente le décodeur.
const PUSH_SLICE: usize = 64 * 1024;

/// Résultat de l'analyse d'un en-tête de morceau.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Header {
    /// `\n#<size>\n` : taille et nombre d'octets de l'en-tête.
    Chunk { size: u64, length: usize },
    /// `\n##\n`.
    End,
}

fn invalid_frame(reason: &str) -> ConnectionError {
    ConnectionError::InvalidFrame {
        reason: reason.to_owned(),
    }
}

/// Analyse un en-tête de morceau au début de `bytes`. `Ok(None)` : il manque des octets.
/// Chaque octet est validé dès qu'il est là (un octet invalide est refusé sans attendre la suite).
fn parse_header(bytes: &[u8]) -> Result<Option<Header>, ConnectionError> {
    let Some(&first) = bytes.first() else {
        return Ok(None);
    };
    if first != b'\n' {
        return Err(invalid_frame(
            "en-tête de morceau attendu (LF initial absent)",
        ));
    }
    let Some(&diese) = bytes.get(1) else {
        return Ok(None);
    };
    if diese != b'#' {
        return Err(invalid_frame("en-tête de morceau attendu (« # » absent)"));
    }
    let Some(&start) = bytes.get(2) else {
        return Ok(None);
    };
    if start == b'#' {
        return match bytes.get(3) {
            None => Ok(None),
            Some(b'\n') => Ok(Some(Header::End)),
            Some(_) => Err(invalid_frame("fin de message mal formée après « ## »")),
        };
    }
    if !(b'1'..=b'9').contains(&start) {
        return Err(invalid_frame(
            "taille de morceau invalide (chiffre 1 à 9 attendu, ni zéro initial ni taille nulle)",
        ));
    }
    let mut size = u64::from(start - b'0');
    for (i, &byte) in bytes.iter().enumerate().skip(3) {
        match byte {
            b'\n' => {
                return Ok(Some(Header::Chunk {
                    size,
                    length: i + 1,
                }));
            }
            b'0'..=b'9' => {
                // Un nombre sans zéro initial de 11 chiffres dépasse déjà 4294967295 : la borne
                // de valeur impose aussi la borne de 10 chiffres, et `size` ne déborde jamais.
                size = size * 10 + u64::from(byte - b'0');
                if size > CHUNK_MAX {
                    return Err(invalid_frame(
                        "taille de morceau supérieure à 4294967295 (ou de plus de 10 chiffres)",
                    ));
                }
            }
            _ => {
                return Err(invalid_frame(
                    "caractère invalide dans la taille d'un morceau",
                ));
            }
        }
    }
    Ok(None)
}

fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

/// Position du premier `]]>]]>` dans `bytes` à partir de `since`.
fn find_separator(bytes: &[u8], since: usize) -> Option<usize> {
    bytes
        .get(since..)?
        .windows(END_OF_MESSAGE.len())
        .position(|window| window == END_OF_MESSAGE)
        .map(|i| i + since)
}

impl FrameDecoder {
    /// Décodeur dans le mode donné, avec la limite par défaut ([`DEFAULT_MESSAGE_LIMIT`]).
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
    /// let _x = FrameDecoder::new(FrameMode::EndOfMessage);
    /// ```
    pub fn new(mode: FrameMode) -> FrameDecoder {
        FrameDecoder {
            mode,
            limit: DEFAULT_MESSAGE_LIMIT,
            buffer: Vec::new(),
            pos: 0,
            scan: 0,
            message_start: true,
            current: Vec::new(),
            state: ChunksState::Header { first: true },
            boundary: false,
            error: None,
        }
    }

    /// Règle la taille maximale d'un message, en octets (`0` est refusé en pratique : tout message
    /// non vide dépasse la limite).
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
    /// let _x = FrameDecoder::new(FrameMode::Chunks).with_limit(1_048_576);
    /// ```
    pub fn with_limit(mut self, bytes: usize) -> FrameDecoder {
        self.limit = bytes;
        self
    }

    /// Mode courant.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
    /// let d = FrameDecoder::new(FrameMode::EndOfMessage);
    /// assert_eq!(d.mode(), FrameMode::EndOfMessage);
    /// ```
    pub fn mode(&self) -> FrameMode {
        self.mode
    }

    /// Limite de taille d'un message, en octets.
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_connect::netconf_transport::FrameDecoder) -> usize {
    /// d.limit()
    /// # }
    /// ```
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Ajoute des octets et rend tous les messages complets du mode courant (voir le type).
    ///
    /// # Erreurs
    ///
    /// `InvalidFrame`, `MessageTooBig` (voir le type). Les messages complets décodés avant
    /// l'erreur dans le même appel sont perdus : l'erreur ferme la session.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
    /// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
    /// let mut d = FrameDecoder::new(FrameMode::EndOfMessage);
    /// let m = d.push(b"<hello/>]]>]]><rpc")?;
    /// assert_eq!(m, vec![b"<hello/>".to_vec()]);
    /// # Ok(()) }
    /// ```
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, ConnectionError> {
        self.verify_state()?;
        let mut messages = Vec::new();
        for slice in bytes.chunks(PUSH_SLICE) {
            self.add(slice);
            while let Some(message) = self.next()? {
                messages.push(message);
            }
        }
        Ok(messages)
    }

    /// Ajoute des octets au tampon **sans rien décoder** : ni syntaxe, ni taille de message (ces
    /// contrôles se font dans `next`). Elle ne vérifie que deux choses, immédiatement :
    ///
    /// - le décodeur n'est pas déjà en erreur (sinon la même catégorie d'erreur) ;
    /// - le tampon des octets **pas encore analysés** ne dépasse pas `limit + 64` octets
    ///   (marge pour séparateurs, blancs et en-têtes) : `MessageTooBig`. Cela borne la mémoire
    ///   quand l'appelant oublie d'appeler `next` ; `next` consomme les octets au fur et à
    ///   mesure (un morceau complet passe du tampon au message en cours), donc `feed` suivi
    ///   de `next` en boucle ne dépasse jamais cette borne tant que les lectures sont de taille
    ///   raisonnable. `push` découpe lui-même une grosse entrée en tranches pour que la règle
    ///   ne s'applique pas à tort.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
    /// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
    /// let mut d = FrameDecoder::new(FrameMode::EndOfMessage);
    /// d.feed(b"<hello/>]]>]]>")?;
    /// assert!(d.next()?.is_some());
    /// # Ok(()) }
    /// ```
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), ConnectionError> {
        self.verify_state()?;
        let waiting = self.buffer.len() - self.pos;
        if waiting.saturating_add(bytes.len()) > self.limit.saturating_add(BUFFER_MARGIN) {
            return Err(self.fail(ConnectionError::MessageTooBig {
                limit: self.limit,
            }));
        }
        self.add(bytes);
        Ok(())
    }

    /// Rend le prochain message complet déjà alimenté, s'il y en a un (`Ok(None)` sinon).
    ///
    /// ```no_run
    /// # fn exemple(d: &mut nos_connect::netconf_transport::FrameDecoder)
    /// #     -> Result<(), nos_connect::errors::ConnectionError> {
    /// while let Some(message) = d.next()? {
    ///     println!("{} octets", message.len());
    /// }
    /// # Ok(()) }
    /// ```
    pub fn next(&mut self) -> Result<Option<Vec<u8>>, ConnectionError> {
        self.verify_state()?;
        let outcome = match self.mode {
            FrameMode::EndOfMessage => self.next_end_of_message(),
            FrameMode::Chunks => self.next_chunks(),
        };
        match outcome {
            Ok(Some(message)) => {
                self.boundary = true;
                self.compact();
                Ok(Some(message))
            }
            Ok(None) => {
                self.boundary = false;
                self.compact();
                Ok(None)
            }
            Err(error) => Err(self.fail(error)),
        }
    }

    /// Change de mode entre deux messages. Les octets en attente sont relus dans le nouveau
    /// mode. Ne fait rien si le mode est déjà celui demandé. Appelé au milieu d'un message
    /// (octets en attente d'un message incomplet), le décodeur passe à l'état d'erreur.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
    /// let mut d = FrameDecoder::new(FrameMode::EndOfMessage);
    /// d.change_mode(FrameMode::Chunks);
    /// assert_eq!(d.mode(), FrameMode::Chunks);
    /// ```
    pub fn change_mode(&mut self, mode: FrameMode) {
        if self.mode == mode || self.error.is_some() {
            return;
        }
        if self.middle_of_message() {
            self.fail(invalid_frame("changement de mode au milieu d'un message"));
            return;
        }
        self.mode = mode;
        self.current.clear();
        self.state = ChunksState::Header { first: true };
        self.message_start = true;
        self.scan = self.pos;
    }

    /// Nombre d'octets reçus et pas encore rendus (message incomplet).
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_connect::netconf_transport::FrameDecoder) -> usize {
    /// d.pending_bytes()
    /// # }
    /// ```
    pub fn pending_bytes(&self) -> usize {
        (self.buffer.len() - self.pos) + self.current.len()
    }

    /// À appeler quand le flux se termine : `InvalidFrame` (« flux terminé au milieu d'un
    /// message ») s'il reste un message incomplet, `Ok(())` sinon.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::{FrameDecoder, FrameMode};
    /// let d = FrameDecoder::new(FrameMode::Chunks);
    /// assert!(d.terminate().is_ok());
    /// ```
    pub fn terminate(self) -> Result<(), ConnectionError> {
        self.end_of_flow()
    }

    /// Contrôle de fin de flux, sans consommer le décodeur.
    fn end_of_flow(&self) -> Result<(), ConnectionError> {
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        if self.middle_of_message_strict() {
            Err(invalid_frame("flux terminé au milieu d'un message"))
        } else {
            Ok(())
        }
    }

    fn verify_state(&self) -> Result<(), ConnectionError> {
        match &self.error {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    /// Passe à l'état d'erreur (définitif) et rend l'erreur.
    fn fail(&mut self, error: ConnectionError) -> ConnectionError {
        self.error = Some(error.clone());
        self.buffer = Vec::new();
        self.pos = 0;
        self.current = Vec::new();
        error
    }

    /// Ajoute des octets sans contrôle de taille (l'appelant borne les tranches).
    fn add(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
        self.boundary = false;
    }

    /// Libère les octets déjà consommés quand ils sont nombreux.
    fn compact(&mut self) {
        if self.pos == self.buffer.len() {
            self.buffer.clear();
            self.pos = 0;
            self.scan = 0;
        } else if self.pos >= 64 * 1024 && self.pos * 2 >= self.buffer.len() {
            self.buffer.drain(..self.pos);
            self.scan = self.scan.saturating_sub(self.pos);
            self.pos = 0;
        }
    }

    /// Un message est commencé (octets non blancs en attente, ou analyse entamée).
    fn middle_of_message_strict(&self) -> bool {
        let waiting = &self.buffer[self.pos..];
        match self.mode {
            FrameMode::EndOfMessage => {
                !self.message_start || !waiting.iter().copied().all(is_blank)
            }
            FrameMode::Chunks => {
                self.state != (ChunksState::Header { first: true })
                    || !self.current.is_empty()
                    || !waiting.is_empty()
            }
        }
    }

    /// Comme la version stricte, mais les octets en attente juste après un message rendu par
    /// `next` appartiennent au message suivant : ils seront relus dans le nouveau mode.
    fn middle_of_message(&self) -> bool {
        if self.boundary {
            match self.mode {
                FrameMode::EndOfMessage => !self.message_start,
                FrameMode::Chunks => {
                    self.state != (ChunksState::Header { first: true })
                        || !self.current.is_empty()
                }
            }
        } else {
            self.middle_of_message_strict()
        }
    }

    fn next_end_of_message(&mut self) -> Result<Option<Vec<u8>>, ConnectionError> {
        if self.message_start {
            while self.pos < self.buffer.len() && is_blank(self.buffer[self.pos]) {
                self.pos += 1;
            }
            if self.pos == self.buffer.len() {
                return Ok(None);
            }
            self.message_start = false;
        }
        let since = self.scan.max(self.pos);
        if let Some(end) = find_separator(&self.buffer, since) {
            let size = end - self.pos;
            if size > self.limit {
                return Err(ConnectionError::MessageTooBig {
                    limit: self.limit,
                });
            }
            if size == 0 {
                return Err(invalid_frame("message vide"));
            }
            let message = self.buffer[self.pos..end].to_vec();
            self.pos = end + END_OF_MESSAGE.len();
            self.scan = self.pos;
            self.message_start = true;
            return Ok(Some(message));
        }
        // Le séparateur peut commencer dans les derniers octets : on les réexaminera.
        let remains = END_OF_MESSAGE.len() - 1;
        self.scan = self.buffer.len().saturating_sub(remains).max(self.pos);
        if self.scan - self.pos > self.limit {
            return Err(ConnectionError::MessageTooBig {
                limit: self.limit,
            });
        }
        Ok(None)
    }

    fn next_chunks(&mut self) -> Result<Option<Vec<u8>>, ConnectionError> {
        loop {
            match self.state {
                ChunksState::Header { first } => {
                    let end = self.buffer.len().min(self.pos + HEADER_MAX);
                    match parse_header(&self.buffer[self.pos..end])? {
                        None => return Ok(None),
                        Some(Header::End) => {
                            if first {
                                return Err(invalid_frame("fin de message sans aucun morceau"));
                            }
                            self.pos += 4;
                            self.state = ChunksState::Header { first: true };
                            return Ok(Some(std::mem::take(&mut self.current)));
                        }
                        Some(Header::Chunk { size, length }) => {
                            let total = (self.current.len() as u64).saturating_add(size);
                            if total > self.limit as u64 {
                                return Err(ConnectionError::MessageTooBig {
                                    limit: self.limit,
                                });
                            }
                            self.pos += length;
                            self.state = ChunksState::Load { remaining: size };
                        }
                    }
                }
                ChunksState::Load { remaining } => {
                    let available = (self.buffer.len() - self.pos) as u64;
                    let socket = remaining.min(available);
                    if socket == 0 {
                        return Ok(None);
                    }
                    // `socket` <= octets disponibles : tient dans un usize.
                    let socket_bytes = socket as usize;
                    self.current
                        .extend_from_slice(&self.buffer[self.pos..self.pos + socket_bytes]);
                    self.pos += socket_bytes;
                    self.state = if remaining == socket {
                        ChunksState::Header { first: false }
                    } else {
                        ChunksState::Load {
                            remaining: remaining - socket,
                        }
                    };
                }
            }
        }
    }
}

/// Encode un message pour l'envoi.
///
/// - [`FrameMode::EndOfMessage`] : le message suivi de `]]>]]>`.
/// - [`FrameMode::Chunks`] : `\n#<size>\n<message>\n##\n`, en **un seul morceau** (la
///   taille est le nombre d'octets UTF-8) ; un message de plus de 4294967295 octets est
///   découpé en plusieurs morceaux de cette taille au plus. Exemple : `<rpc/>` donne
///   `\n#6\n<rpc/>\n##\n`.
///
/// Précondition (vérifiée par [`TransportNetconf::send`], pas ici) : le message est non vide,
/// et ne contient pas `]]>]]>` en mode fin de message. Un message vide est encodé en
/// `\n##\n` / `]]>]]>` seuls, que le décodeur refuse.
///
/// ```no_run
/// use nos_connect::netconf_transport::{encode_frame, FrameMode};
/// assert_eq!(encode_frame(b"<rpc/>", FrameMode::Chunks), b"\n#6\n<rpc/>\n##\n".to_vec());
/// assert_eq!(encode_frame(b"<rpc/>", FrameMode::EndOfMessage), b"<rpc/>]]>]]>".to_vec());
/// ```
pub fn encode_frame(message: &[u8], mode: FrameMode) -> Vec<u8> {
    match mode {
        FrameMode::EndOfMessage => {
            let mut output = Vec::with_capacity(message.len() + END_OF_MESSAGE.len());
            output.extend_from_slice(message);
            output.extend_from_slice(END_OF_MESSAGE);
            output
        }
        FrameMode::Chunks => {
            let maximum = usize::try_from(CHUNK_MAX).unwrap_or(usize::MAX);
            let mut output = Vec::with_capacity(message.len() + 32);
            for chunk in message.chunks(maximum) {
                output.extend_from_slice(format!("\n#{}\n", chunk.len()).as_bytes());
                output.extend_from_slice(chunk);
            }
            output.extend_from_slice(b"\n##\n");
            output
        }
    }
}

/// Secret (mot de passe, phrase de passe) : `Debug` et `Display` affichent `***`.
///
/// Le contenu ne se lit que par [`Secret::expose`], appelé uniquement au moment de
/// l'authentification SSH. La mémoire n'est **pas effacée** à la destruction (pas de `zeroize`
/// en J1 : point ouvert). Pas de `PartialEq` ni de `Hash` (pas de comparaison de secrets), pas
/// de `serde`. En J1, les secrets viennent de variables d'environnement
/// ([`Secret::from_env`], catalogue §6.8).
///
/// ```
/// use nos_connect::netconf_transport::Secret;
/// let s = Secret::new("tres-secret".to_owned());
/// assert_eq!(format!("{s:?}"), "***");
/// assert_eq!(s.to_string(), "***");
/// ```
#[derive(Clone)]
pub struct Secret {
    value: String,
}

impl Secret {
    /// Enveloppe une valeur déjà en mémoire (tests, valeurs lues ailleurs).
    ///
    /// ```
    /// use nos_connect::netconf_transport::Secret;
    /// let _s = Secret::new("valeur".to_owned());
    /// ```
    pub fn new(value: String) -> Secret {
        Secret { value }
    }

    /// Lit la variable d'environnement `variable_name`.
    ///
    /// # Erreurs
    ///
    /// `SecretAbsent { variable }` si elle est absente, vide ou non UTF-8 ; l'erreur nomme la
    /// variable, jamais une valeur.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::Secret;
    /// # fn main() -> Result<(), nos_connect::errors::ConnectionError> {
    /// let _s = Secret::from_env("NOS_MDP_EXEMPLE")?;
    /// # Ok(()) }
    /// ```
    pub fn from_env(variable_name: &str) -> Result<Secret, ConnectionError> {
        match std::env::var(variable_name) {
            Ok(value) if !value.is_empty() => Ok(Secret { value }),
            _ => Err(ConnectionError::SecretAbsent {
                variable: variable_name.to_owned(),
            }),
        }
    }

    /// Valeur en clair. À n'appeler que pour authentifier ; ne jamais l'afficher, la journaliser
    /// ni la mettre dans une erreur.
    ///
    /// ```
    /// use nos_connect::netconf_transport::Secret;
    /// let s = Secret::new("v".to_owned());
    /// assert_eq!(s.expose(), "v");
    /// ```
    pub fn expose(&self) -> &str {
        &self.value
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

/// Moyen d'authentification auprès de l'équipement. `Debug` ne montre aucun secret.
///
/// En J1 seul `Password` est réalisé (WP118) ; `Key` est accepté par le type mais rend
/// `Ssh { message: "authentication by clusteré non available" }` tant qu'un WP ne le réalise pas.
///
/// ```
/// use nos_connect::netconf_transport::{Authentication, Secret};
/// let a = Authentication::Password(Secret::new("x".to_owned()));
/// assert!(!format!("{a:?}").contains('x'));
/// ```
#[derive(Debug, Clone)]
pub enum Authentication {
    /// Mot de passe (SSH `password`).
    Password(Secret),
    /// Clé privée lue dans un fichier.
    Key {
        /// Chemin de la clé privée (format OpenSSH).
        path: PathBuf,
        /// Phrase de passe de la clé, si elle est chiffrée.
        phrase: Option<Secret>,
    },
}

/// Politique de vérification de la clé d'hôte SSH. **Il n'existe aucune option qui accepte une
/// clé inconnue sans vérification** (RFC 6242 §6, `NSO-DEVICE-HOSTKEY-03`).
///
/// ```
/// use nos_connect::netconf_transport::HostVerification;
/// let _v = HostVerification::Fingerprint("SHA256:abc".to_owned());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostVerification {
    /// Empreinte SHA-256 attendue de la clé d'hôte, au format OpenSSH :
    /// `SHA256:` suivi de 43 caractères base64 sans `=`. Une valeur vide ou mal formée est
    /// refusée **avant** toute connexion réseau (`Ssh`).
    Fingerprint(String),
    /// Fichier au format `known_hosts` d'OpenSSH. Règles :
    ///
    /// - la cible est cherchée sous `[host]:port` ; une entrée `host` sans crochets ne vaut que
    ///   pour le port 22 et ne convient donc pas au port 830 ;
    /// - plusieurs clés pour le même hôte : **une seule** doit correspondre ;
    /// - une entrée `@revoked` qui correspond à la clé présentée : refus (`HostKeyRefused`),
    ///   même si une autre entrée l'accepte ;
    /// - entrées d'hôte **hachées** (`|1|...`) et `@cert-authority` : refus explicite en J1,
    ///   jamais ignorées en silence (`Ssh`, dont le message dit que ce type d'entrée n'est pas
    ///   pris en charge) ;
    /// - hôte absent : `HostKeyRefused` avec `fingerprint_expected: None` ; hôte présent avec
    ///   d'autres clés seulement : `HostKeyRefused` avec l'empreinte d'une des clés attendues.
    ///
    /// Fichier illisible : `Io`.
    KnownFile(PathBuf),
}

/// Délais du transport. Défauts : 10 s pour la connexion, 60 s pour une réponse (délai
/// d'**inactivité** : voir `TransportNetconf::receive`).
///
/// ```
/// use std::time::Duration;
/// use nos_connect::netconf_transport::TransportTimeouts;
/// let d = TransportTimeouts::default();
/// assert_eq!(d.connection, Duration::from_secs(10));
/// assert_eq!(d.response, Duration::from_secs(60));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportTimeouts {
    /// Délai pour établir la connexion TCP, la session SSH et ouvrir le sous-système. Au-delà :
    /// `TimeoutExceeded { operation: "connection" }`.
    pub connection: Duration,
    /// Délai d'inactivité pendant l'attente d'un message de l'équipement (`receive`) : relancé à
    /// chaque octet reçu. Au-delà : `TimeoutExceeded`.
    pub response: Duration,
}

impl Default for TransportTimeouts {
    fn default() -> TransportTimeouts {
        TransportTimeouts {
            connection: Duration::from_secs(10),
            response: Duration::from_secs(60),
        }
    }
}

/// Où et comment se connecter. `Debug` ne montre aucun secret.
///
/// ```
/// use nos_connect::netconf_transport::{Authentication, SshTarget, Secret, HostVerification};
/// let c = SshTarget::new_value(
///     "198.51.100.7",
///     "admin",
///     Authentication::Password(Secret::new("x".to_owned())),
///     HostVerification::Fingerprint("SHA256:abc".to_owned()),
/// );
/// assert_eq!(c.port, 830);
/// assert_eq!(c.address(), "198.51.100.7:830");
/// ```
#[derive(Debug, Clone)]
pub struct SshTarget {
    /// Nom ou adresse de l'équipement.
    pub host: String,
    /// Port TCP ; 830 par défaut ([`NETCONF_DEFAULT_PORT`]).
    pub port: u16,
    /// Nom d'utilisateur SSH.
    pub user: String,
    /// Authentification.
    pub authentication: Authentication,
    /// Vérification de la clé d'hôte (obligatoire).
    pub verification: HostVerification,
}

impl SshTarget {
    /// Cible sur le port 830.
    ///
    /// ```
    /// # use nos_connect::netconf_transport::*;
    /// let c = SshTarget::new_value("h", "u", Authentication::Password(Secret::new(String::new())),
    ///     HostVerification::Fingerprint("SHA256:a".to_owned()));
    /// assert_eq!(c.port, NETCONF_DEFAULT_PORT);
    /// ```
    pub fn new_value(
        host: &str,
        user: &str,
        authentication: Authentication,
        verification: HostVerification,
    ) -> SshTarget {
        SshTarget {
            host: host.to_owned(),
            port: NETCONF_DEFAULT_PORT,
            user: user.to_owned(),
            authentication,
            verification,
        }
    }

    /// `host:port`, forme utilisée dans les erreurs (`[host]:port` si l'hôte est une adresse
    /// IPv6).
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_connect::netconf_transport::SshTarget) -> String {
    /// c.address()
    /// # }
    /// ```
    pub fn address(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Flux d'une session SSH ouverte sur le sous-système `netconf` (type opaque : le type de canal
/// de `russh` ne fait pas partie du contrat).
///
/// ```no_run
/// # fn exige_flux<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>() {}
/// # exige_flux::<nos_connect::netconf_transport::SshFlow>();
/// ```
pub struct SshFlow {
    channel: russh::ChannelStream<russh::client::Msg>,
    session: Option<russh::client::Handle<ClientManager>>,
    disconnection: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    eof_sent: bool,
}

impl fmt::Debug for SshFlow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FluxSsh").finish_non_exhaustive()
    }
}

impl AsyncRead for SshFlow {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().channel).poll_read(cx, buf)
    }
}

impl AsyncWrite for SshFlow {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().channel).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().channel).poll_flush(cx)
    }

    /// Envoie la fin de flux sur le canal puis déconnecte la session SSH. Les erreurs de cette
    /// fermeture sont ignorées : le pair a pu partir avant nous.
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.eof_sent {
            let _ignore = ready!(Pin::new(&mut this.channel).poll_shutdown(cx));
            this.eof_sent = true;
        }
        if let Some(session) = this.session.take() {
            this.disconnection = Some(Box::pin(async move {
                let _ignore = session
                    .disconnect(russh::Disconnect::ByApplication, "fermeture", "fr")
                    .await;
            }));
        }
        if let Some(disconnection) = this.disconnection.as_mut() {
            ready!(disconnection.as_mut().poll(cx));
            this.disconnection = None;
        }
        Poll::Ready(Ok(()))
    }
}

/// Transport NETCONF : envoie et reçoit des **messages entiers** (sans découpage visible).
///
/// # Comportement
///
/// - Mode initial [`FrameMode::EndOfMessage`] (les `<hello>`). [`TransportNetconf::pass_chunks`]
///   bascule en [`FrameMode::Chunks`] pour les deux sens ; `ClientNetconf` l'appelle quand
///   `base:1.1` est annoncé des deux côtés (RFC 6241 §8.1).
/// - `send` refuse un message vide, et en mode fin de message un message qui contient
///   `]]>]]>` (`InvalidFrame`).
/// - `receive` rend le prochain message complet ; il échoue (`TimeoutExceeded`) si rien n'arrive
///   pendant `TransportTimeouts::response` (délai d'inactivité). Fin du flux au milieu d'un message : `InvalidFrame` ; fin du flux entre
///   deux messages : `ClosedSession`. Après toute erreur de `receive` ou d'`send`, le
///   transport est inutilisable (`ClosedSession`).
/// - Les erreurs de réseau et de SSH nomment l'équipement (`host:port`, ou le nom donné par
///   [`TransportNetconf::with_name`]) ; aucune ne contient un secret. `send` et `receive`
///   rendent l'erreur de fond (sans `Operation`) : c'est `ClientNetconf` qui ajoute l'équipement
///   et l'opération.
///
/// ```no_run
/// use nos_connect::netconf_transport::{TransportTimeouts, TransportNetconf};
/// # async fn exemple() -> Result<(), nos_connect::errors::ConnectionError> {
/// let (client, _server) = tokio::io::duplex(65536);
/// let mut transport = TransportNetconf::on_flow(client, TransportTimeouts::default());
/// transport.send(b"<hello/>").await?;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct TransportNetconf<F> {
    flow: F,
    decoder: FrameDecoder,
    name: String,
    timeouts: TransportTimeouts,
    operation: String,
    unusable: bool,
}

impl<F> TransportNetconf<F>
where
    F: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// Transport sur un flux déjà ouvert (flux en mémoire, simulateur, canal SSH déjà ouvert).
    /// Le nom de l'équipement dans les erreurs est `"flow"` tant que [`TransportNetconf::with_name`]
    /// n'est pas appelé.
    ///
    /// ```no_run
    /// # use nos_connect::netconf_transport::*;
    /// let (a, _b) = tokio::io::duplex(1024);
    /// let _t = TransportNetconf::on_flow(a, TransportTimeouts::default());
    /// ```
    pub fn on_flow(flow: F, timeouts: TransportTimeouts) -> TransportNetconf<F> {
        TransportNetconf {
            flow,
            decoder: FrameDecoder::new(FrameMode::EndOfMessage),
            name: "flux".to_owned(),
            timeouts,
            operation: "transport".to_owned(),
            unusable: false,
        }
    }

    /// Donne le nom (équipement ou `host:port`) utilisé dans les erreurs.
    ///
    /// ```no_run
    /// # use nos_connect::netconf_transport::*;
    /// # let (a, _b) = tokio::io::duplex(1024);
    /// let _t = TransportNetconf::on_flow(a, TransportTimeouts::default()).with_name("pe1");
    /// ```
    pub fn with_name(mut self, name: &str) -> TransportNetconf<F> {
        self.name = name.to_owned();
        self
    }

    /// Règle la taille maximale d'un message reçu (voir [`FrameDecoder::with_limit`]).
    ///
    /// ```no_run
    /// # use nos_connect::netconf_transport::*;
    /// # let (a, _b) = tokio::io::duplex(1024);
    /// let _t = TransportNetconf::on_flow(a, TransportTimeouts::default()).with_limit(1_048_576);
    /// ```
    pub fn with_limit(mut self, bytes: usize) -> TransportNetconf<F> {
        self.decoder.limit = bytes;
        self
    }

    /// Nom utilisé dans les erreurs.
    ///
    /// ```no_run
    /// # fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &nos_connect::netconf_transport::TransportNetconf<F>) -> &str {
    /// t.name()
    /// # }
    /// ```
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Mode de découpage courant.
    ///
    /// ```no_run
    /// # fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &nos_connect::netconf_transport::TransportNetconf<F>)
    /// #     -> nos_connect::netconf_transport::FrameMode {
    /// t.mode()
    /// # }
    /// ```
    pub fn mode(&self) -> FrameMode {
        self.decoder.mode()
    }

    /// Nom de l'opération NETCONF mis dans `TimeoutExceeded.operation` (`hello`, `get-config`...).
    /// `ClientNetconf` le règle avant chaque échange ; sans lui la valeur est `"transport"`.
    ///
    /// ```no_run
    /// # fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &mut nos_connect::netconf_transport::TransportNetconf<F>) {
    /// t.current_operation("get-config");
    /// # }
    /// ```
    pub fn current_operation(&mut self, operation: &str) {
        self.operation = operation.to_owned();
    }

    /// Délais réglés.
    ///
    /// ```no_run
    /// # fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &nos_connect::netconf_transport::TransportNetconf<F>)
    /// #     -> nos_connect::netconf_transport::TransportTimeouts {
    /// t.timeouts()
    /// # }
    /// ```
    pub fn timeouts(&self) -> TransportTimeouts {
        self.timeouts
    }

    /// Envoie un message entier (encodé selon le mode courant, écrit d'un seul bloc puis vidé).
    ///
    /// # Erreurs
    ///
    /// `InvalidFrame` (message vide ou contenant `]]>]]>` en mode fin de message), `Network`,
    /// `ClosedSession`, `TimeoutExceeded` (écriture bloquée pendant `TransportTimeouts::response`, avec
    /// l'opération courante).
    ///
    /// ```no_run
    /// # async fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &mut nos_connect::netconf_transport::TransportNetconf<F>)
    /// #     -> Result<(), nos_connect::errors::ConnectionError> {
    /// t.send(b"<rpc message-id=\"1\"/>").await
    /// # }
    /// ```
    pub async fn send(&mut self, message: &[u8]) -> Result<(), ConnectionError> {
        if self.unusable {
            return Err(ConnectionError::ClosedSession);
        }
        let outcome = self.write_message(message).await;
        if outcome.is_err() {
            self.unusable = true;
        }
        outcome
    }

    /// Reçoit le prochain message complet (sans découpage).
    ///
    /// Le délai `TransportTimeouts::response` est un délai d'**inactivité** : il est relancé à
    /// chaque lecture qui rapporte des octets, et expire quand rien n'arrive pendant cette durée.
    ///
    /// # Erreurs
    ///
    /// `TimeoutExceeded` (avec l'opération courante, voir [`TransportNetconf::current_operation`]), `InvalidFrame`, `MessageTooBig`, `Network`,
    /// `ClosedSession` (voir le type).
    ///
    /// ```no_run
    /// # async fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &mut nos_connect::netconf_transport::TransportNetconf<F>)
    /// #     -> Result<Vec<u8>, nos_connect::errors::ConnectionError> {
    /// t.receive().await
    /// # }
    /// ```
    pub async fn receive(&mut self) -> Result<Vec<u8>, ConnectionError> {
        if self.unusable {
            return Err(ConnectionError::ClosedSession);
        }
        let outcome = self.read_message().await;
        if outcome.is_err() {
            self.unusable = true;
        }
        outcome
    }

    /// Passe au découpage en morceaux, dans les deux sens, à partir du prochain message.
    ///
    /// ```no_run
    /// # fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: &mut nos_connect::netconf_transport::TransportNetconf<F>) {
    /// t.pass_chunks();
    /// # }
    /// ```
    pub fn pass_chunks(&mut self) {
        self.decoder.change_mode(FrameMode::Chunks);
    }

    /// Ferme le canal (et la session SSH) proprement. Ne cherche pas à lire ce que l'équipement
    /// pourrait encore envoyer.
    ///
    /// ```no_run
    /// # async fn exemple<F: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
    /// #     t: nos_connect::netconf_transport::TransportNetconf<F>)
    /// #     -> Result<(), nos_connect::errors::ConnectionError> {
    /// t.close().await
    /// # }
    /// ```
    pub async fn close(mut self) -> Result<(), ConnectionError> {
        let duration = self.timeouts.response;
        match tokio::time::timeout(duration, self.flow.shutdown()).await {
            Err(_) => Err(ConnectionError::TimeoutExceeded {
                operation: "fermeture".to_owned(),
                duration,
            }),
            Ok(Err(error)) if !closing_already_done(error.kind()) => {
                Err(ConnectionError::Network {
                    host: self.name,
                    message: error.to_string(),
                })
            }
            Ok(_) => Ok(()),
        }
    }

    async fn write_message(&mut self, message: &[u8]) -> Result<(), ConnectionError> {
        if message.is_empty() {
            return Err(invalid_frame("message vide"));
        }
        let mode = self.decoder.mode();
        if mode == FrameMode::EndOfMessage && contains_separator(message) {
            return Err(invalid_frame(
                "le message contient la séquence de fin de message",
            ));
        }
        let frame = encode_frame(message, mode);
        let duration = self.timeouts.response;
        let flow = &mut self.flow;
        let writing = async {
            flow.write_all(&frame).await?;
            flow.flush().await
        };
        match tokio::time::timeout(duration, writing).await {
            Err(_) => Err(ConnectionError::TimeoutExceeded {
                operation: self.operation.clone(),
                duration,
            }),
            Ok(Err(error)) => Err(ConnectionError::Network {
                host: self.name.clone(),
                message: error.to_string(),
            }),
            Ok(Ok(())) => {
                tracing::debug!(device = %self.name, bytes = frame.len(), "trame envoyée");
                Ok(())
            }
        }
    }

    async fn read_message(&mut self) -> Result<Vec<u8>, ConnectionError> {
        let duration = self.timeouts.response;
        let mut reading = vec![0u8; READ_SIZE];
        loop {
            if let Some(message) = self.decoder.next()? {
                tracing::debug!(device = %self.name, bytes = message.len(), "message reçu");
                return Ok(message);
            }
            match tokio::time::timeout(duration, self.flow.read(&mut reading)).await {
                Err(_) => {
                    return Err(ConnectionError::TimeoutExceeded {
                        operation: self.operation.clone(),
                        duration,
                    });
                }
                Ok(Err(error)) => {
                    return Err(ConnectionError::Network {
                        host: self.name.clone(),
                        message: error.to_string(),
                    });
                }
                Ok(Ok(0)) => {
                    self.decoder.end_of_flow()?;
                    return Err(ConnectionError::ClosedSession);
                }
                Ok(Ok(consumed_all)) => self.decoder.add(&reading[..consumed_all]),
            }
        }
    }
}

/// Taille d'une lecture sur le flux.
const READ_SIZE: usize = 16 * 1024;

fn contains_separator(message: &[u8]) -> bool {
    find_separator(message, 0).is_some()
}

/// Erreurs d'écriture qui disent seulement que le pair est déjà parti.
fn closing_already_done(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind;
    matches!(
        kind,
        ErrorKind::BrokenPipe
            | ErrorKind::NotConnected
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
    )
}

/// Ce que la politique de clé d'hôte a retenu pour la cible.
#[derive(Debug)]
enum Policy {
    Fingerprint(String),
    Known(Vec<KnownEntry>),
}

/// Entrée `known_hosts` qui vise la cible.
#[derive(Debug)]
struct KnownEntry {
    fingerprint: String,
    revoked_entry: bool,
}

impl Policy {
    fn verify(&self, host: &str, key: &PublicKey) -> Result<(), ConnectionError> {
        let received_entry = key.fingerprint(HashAlg::Sha256).to_string();
        let denial = |expected_value: Option<String>| ConnectionError::HostKeyRefused {
            host: host.to_owned(),
            fingerprint_received: received_entry.clone(),
            fingerprint_expected: expected_value,
        };
        match self {
            Policy::Fingerprint(expected_value) => {
                if *expected_value == received_entry {
                    Ok(())
                } else {
                    Err(denial(Some(expected_value.clone())))
                }
            }
            Policy::Known(entries) => {
                let first_expected = entries
                    .iter()
                    .find(|e| !e.revoked_entry)
                    .map(|e| e.fingerprint.clone());
                if entries.iter().any(|e| e.revoked_entry && e.fingerprint == received_entry) {
                    return Err(denial(first_expected));
                }
                if entries.iter().any(|e| !e.revoked_entry && e.fingerprint == received_entry) {
                    Ok(())
                } else {
                    Err(denial(first_expected))
                }
            }
        }
    }
}

/// Une empreinte attendue est `SHA256:` suivi de 43 caractères base64 sans `=`.
fn fingerprint_well_formed(fingerprint: &str) -> bool {
    match fingerprint.strip_prefix("SHA256:") {
        Some(remains) => {
            remains.len() == 43
                && remains
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
        }
        None => false,
    }
}

/// Lit un fichier `known_hosts` et garde les entrées qui visent `pattern` (`[host]:port`).
/// Les entrées hachées et `@cert-authority` sont refusées, jamais ignorées.
fn read_known_hosts(
    text: &str,
    pattern: &str,
    address: &str,
) -> Result<Vec<KnownEntry>, ConnectionError> {
    let ssh = |message: String| ConnectionError::Ssh {
        host: address.to_owned(),
        message,
    };
    let mut entries = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let number_value = index + 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(mut hotes) = fields.next() else {
            continue;
        };
        let mut revoked_entry = false;
        if hotes.starts_with('@') {
            match hotes {
                "@revoked" => revoked_entry = true,
                "@cert-authority" => {
                    return Err(ssh(format!(
                        "known_hosts ligne {number_value} : les entrées @cert-authority ne sont pas prises en charge"
                    )));
                }
                other => {
                    return Err(ssh(format!(
                        "known_hosts ligne {number_value} : marqueur {other} inconnu"
                    )));
                }
            }
            let Some(next) = fields.next() else {
                continue;
            };
            hotes = next;
        }
        if hotes.starts_with('|') {
            return Err(ssh(format!(
                "known_hosts ligne {number_value} : les entrées d'hôte hachées ne sont pas prises en charge"
            )));
        }
        let (Some(type_cle), Some(base64)) = (fields.next(), fields.next()) else {
            continue;
        };
        if !hotes.split(',').any(|m| m.eq_ignore_ascii_case(pattern)) {
            continue;
        }
        let key = PublicKey::from_openssh(&format!("{type_cle} {base64}"))
            .map_err(|e| ssh(format!("known_hosts ligne {number_value} : clé illisible ({e})")))?;
        entries.push(KnownEntry {
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
            revoked_entry,
        });
    }
    Ok(entries)
}

/// Vérifie la politique sans réseau : forme de l'empreinte, lecture du fichier `known_hosts`.
async fn prepare_policy(target: &SshTarget, address: &str) -> Result<Policy, ConnectionError> {
    match &target.verification {
        HostVerification::Fingerprint(expected_value) => {
            if fingerprint_well_formed(expected_value) {
                Ok(Policy::Fingerprint(expected_value.clone()))
            } else {
                Err(ConnectionError::Ssh {
                    host: address.to_owned(),
                    message: "empreinte attendue mal formée (SHA256: et 43 caractères base64)"
                        .to_owned(),
                })
            }
        }
        HostVerification::KnownFile(path) => {
            let text = read_file(path).await?;
            let pattern = format!("[{}]:{}", target.host, target.port);
            read_known_hosts(&text, &pattern, address).map(Policy::Known)
        }
    }
}

async fn read_file(path: &Path) -> Result<String, ConnectionError> {
    tokio::fs::read_to_string(path)
        .await
        .map_err(|e| ConnectionError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        })
}

/// Refus de clé d'hôte noté par le gestionnaire, repris par `connect_ssh`.
type SharedDenial = Arc<Mutex<Option<ConnectionError>>>;

/// Gestionnaire `russh` côté client : seule tâche, comparer la clé d'hôte à la politique.
struct ClientManager {
    policy: Policy,
    address: String,
    denial: SharedDenial,
}

impl russh::client::Handler for ClientManager {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let verdict = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                self.policy.verify(&self.address, key)
            }
            PublicKeyOrCertificate::Certificate(_) => Err(ConnectionError::Ssh {
                host: self.address.clone(),
                message: "les certificats d'hôte ne sont pas pris en charge".to_owned(),
            }),
        };
        match verdict {
            Ok(()) => Ok(true),
            Err(error) => {
                if let Ok(mut denial) = self.denial.lock() {
                    *denial = Some(error);
                }
                Ok(false)
            }
        }
    }
}

fn note_denial(denial: &SharedDenial) -> Option<ConnectionError> {
    denial.lock().ok().and_then(|mut r| r.take())
}

/// Étapes 2 à 5 de `connect_ssh` (TCP, clés, authentification, sous-système).
async fn establish(
    target: &SshTarget,
    password: &Secret,
    policy: Policy,
    address: &str,
) -> Result<SshFlow, ConnectionError> {
    let ssh = |e: russh::Error| ConnectionError::Ssh {
        host: address.to_owned(),
        message: e.to_string(),
    };
    let socket = tokio::net::TcpStream::connect((target.host.as_str(), target.port))
        .await
        .map_err(|e| ConnectionError::Network {
            host: address.to_owned(),
            message: e.to_string(),
        })?;
    if let Err(error) = socket.set_nodelay(true) {
        tracing::debug!(device = %address, %error, "TCP_NODELAY non appliqué");
    }
    let denial: SharedDenial = Arc::new(Mutex::new(None));
    let manager = ClientManager {
        policy,
        address: address.to_owned(),
        denial: denial.clone(),
    };
    let config = Arc::new(russh::client::Config::default());
    let mut session = match russh::client::connect_stream(config, socket, manager).await {
        Ok(session) => session,
        Err(error) => return Err(note_denial(&denial).unwrap_or_else(|| ssh(error))),
    };
    if let Some(error) = note_denial(&denial) {
        return Err(error);
    }
    tracing::debug!(device = %address, "clé d'hôte vérifiée");
    let authenticated = session
        .authenticate_password(target.user.clone(), password.expose().to_owned())
        .await
        .map_err(ssh)?;
    if !authenticated.success() {
        return Err(ConnectionError::AuthenticationDenied {
            host: address.to_owned(),
            user: target.user.clone(),
        });
    }
    let mut channel = session.channel_open_session().await.map_err(ssh)?;
    channel
        .request_subsystem(true, "netconf")
        .await
        .map_err(ssh)?;
    loop {
        match channel.wait().await {
            Some(russh::ChannelMsg::Success) => break,
            Some(russh::ChannelMsg::Failure) => {
                return Err(ConnectionError::Ssh {
                    host: address.to_owned(),
                    message: "le sous-système netconf a été refusé".to_owned(),
                });
            }
            Some(_) => {}
            None => {
                return Err(ConnectionError::Ssh {
                    host: address.to_owned(),
                    message: "canal fermé avant l'ouverture du sous-système netconf".to_owned(),
                });
            }
        }
    }
    tracing::debug!(device = %address, "sous-système netconf ouvert");
    Ok(SshFlow {
        channel: channel.into_stream(),
        session: Some(session),
        disconnection: None,
        eof_sent: false,
    })
}

async fn open_ssh(
    target: &SshTarget,
    timeouts: TransportTimeouts,
    address: &str,
) -> Result<TransportNetconf<SshFlow>, ConnectionError> {
    let Authentication::Password(password) = &target.authentication else {
        return Err(ConnectionError::Ssh {
            host: address.to_owned(),
            message: "authentification par clé non disponible".to_owned(),
        });
    };
    let policy = prepare_policy(target, address).await?;
    let steps = establish(target, password, policy, address);
    match tokio::time::timeout(timeouts.connection, steps).await {
        Ok(flow) => Ok(TransportNetconf::on_flow(flow?, timeouts).with_name(address)),
        Err(_) => Err(ConnectionError::TimeoutExceeded {
            operation: "connexion".to_owned(),
            duration: timeouts.connection,
        }),
    }
}

impl TransportNetconf<SshFlow> {
    /// Ouvre une session SSH et le sous-système `netconf`.
    ///
    /// # Ordre imposé
    ///
    /// 1. Validation de la cible sans réseau : empreinte attendue bien formée (`Ssh`).
    /// 2. Connexion TCP (au plus `TransportTimeouts::connection` pour l'ensemble des étapes 2 à 5 ;
    ///    `TimeoutExceeded { operation: "connection" }`) : `Network` avec `host:port`.
    /// 3. Échange de clés SSH. La clé d'hôte est comparée à `verification` **avant toute
    ///    authentification** : en cas de désaccord, la connexion est coupée et l'erreur est
    ///    `HostKeyRefused` ; aucun mot de passe n'a été envoyé (RFC 6242 §6).
    /// 4. Authentification : `AuthenticationDenied { host, user }`.
    /// 5. Ouverture d'un canal de session et demande du **sous-système `netconf`** (jamais un
    ///    shell, RFC 6242 §3) ; refus : `Ssh`.
    ///
    /// Toutes les erreurs de cette fonction sont enveloppées dans `ConnectionError::Operation`
    /// (équipement `host:port`, opération `connection`) ; `cause()` donne `Network`, `Ssh`,
    /// `HostKeyRefused`, `AuthenticationDenied`, `TimeoutExceeded`, `Io`...
    ///
    /// Le transport rendu est en mode [`FrameMode::EndOfMessage`]. Aucun `<hello>` n'est
    /// échangé ici (c'est `ClientNetconf::open`). Le nom du transport est `host:port`.
    ///
    /// Aucun secret n'apparaît dans les erreurs ni dans les traces `tracing`.
    ///
    /// ```no_run
    /// use nos_connect::netconf_transport::*;
    /// # async fn exemple() -> Result<(), nos_connect::errors::ConnectionError> {
    /// let target = SshTarget::new_value(
    ///     "198.51.100.7",
    ///     "admin",
    ///     Authentication::Password(Secret::from_env("NOS_MDP_EXEMPLE")?),
    ///     HostVerification::KnownFile("/etc/nos/hotes_connus".into()),
    /// );
    /// let _t = TransportNetconf::connect_ssh(&target, TransportTimeouts::default()).await?;
    /// # Ok(()) }
    /// ```
    pub async fn connect_ssh(
        target: &SshTarget,
        timeouts: TransportTimeouts,
    ) -> Result<TransportNetconf<SshFlow>, ConnectionError> {
        let address = target.address();
        open_ssh(target, timeouts, &address)
            .await
            .map_err(|source| ConnectionError::Operation {
                device: address.clone(),
                operation: "connexion".to_owned(),
                source: Box::new(source),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> Option<PublicKey> {
        use russh::keys::PrivateKey;
        use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
        PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&[7u8; 32])),
            "",
        )
        .ok()
        .map(|k| k.public_key().clone())
    }

    fn short_timeouts() -> TransportTimeouts {
        TransportTimeouts {
            connection: Duration::from_secs(2),
            response: Duration::from_millis(400),
        }
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn header_all_lengths_from_1_to_10_digits() {
        for digits in 1..=10usize {
            let count = "1".repeat(digits);
            let header = format!("\n#{count}\n");
            let expected = Header::Chunk {
                size: count.parse::<u64>().unwrap_or(0),
                length: digits + 3,
            };
            assert_eq!(parse_header(header.as_bytes()), Ok(Some(expected)));
            // Avec un zéro initial : toujours refusé.
            let with_zero = format!("\n#0{count}\n");
            assert!(
                matches!(
                    parse_header(with_zero.as_bytes()),
                    Err(ConnectionError::InvalidFrame { .. })
                ),
                "zéro initial accepté pour {digits} chiffres"
            );
        }
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn header_bounds_and_prefixes() {
        assert_eq!(
            parse_header(b"\n#4294967295\n"),
            Ok(Some(Header::Chunk {
                size: 4_294_967_295,
                length: 13
            }))
        );
        assert!(parse_header(b"\n#4294967296\n").is_err());
        assert!(parse_header(b"\n#99999999999\n").is_err());
        assert!(parse_header(b"\n#0\n").is_err());
        assert_eq!(parse_header(b"\n##\n"), Ok(Some(Header::End)));
        assert!(parse_header(b"\n##x").is_err());
        // Tout préfixe d'un en-tête valide demande la suite sans erreur.
        let valid = b"\n#1234\n";
        for cut in 0..valid.len() {
            assert_eq!(parse_header(&valid[..cut]), Ok(None), "coupe {cut}");
        }
        assert!(parse_header(b"x").is_err());
        assert!(parse_header(b"\nx").is_err());
    }

    // exigence: RFC6242-4.3-MUST-1
    #[test]
    fn separator_overlapping_each_cut() {
        for flow in [&b"x]]>]]>"[..], &b"]]>]x]]>]]>"[..], &b"a]]>]]]>]]>"[..]] {
            let expected: Vec<u8> = flow[..flow.len() - 6].to_vec();
            for outage in 0..=flow.len() {
                let mut decoder = FrameDecoder::new(FrameMode::EndOfMessage);
                let mut messages = Vec::new();
                for slice in [&flow[..outage], &flow[outage..]] {
                    messages.extend(decoder.push(slice).unwrap_or_default());
                }
                assert_eq!(messages, vec![expected.clone()], "coupure {outage}");
            }
        }
        assert_eq!(find_separator(b"ab]]>]]>", 0), Some(2));
        assert_eq!(find_separator(b"ab]]>]]>", 3), None);
        assert_eq!(find_separator(b"ab", 9), None);
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn secret_masked_in_debug_and_display() {
        let secret = Secret::new("motdepasse-visible".to_owned());
        assert_eq!(format!("{secret:?}"), "***");
        assert_eq!(format!("{secret}"), "***");
        assert_eq!(secret.expose(), "motdepasse-visible");
        let auth = Authentication::Password(secret);
        assert!(!format!("{auth:?}").contains("motdepasse-visible"));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn encoder_empty_and_simple_messages() {
        assert_eq!(encode_frame(b"", FrameMode::Chunks), b"\n##\n".to_vec());
        assert_eq!(
            encode_frame(b"", FrameMode::EndOfMessage),
            b"]]>]]>".to_vec()
        );
        assert_eq!(
            encode_frame(b"abc", FrameMode::Chunks),
            b"\n#3\nabc\n##\n".to_vec()
        );
    }

    // exigence: RFC6242-4.2-MUST-2
    #[test]
    fn default_limit_and_feed_after_consumption() {
        assert_eq!(DEFAULT_MESSAGE_LIMIT, 268_435_456);
        assert_eq!(
            FrameDecoder::new(FrameMode::Chunks).limit(),
            268_435_456
        );
        // Les octets déjà consommés ne comptent pas dans la borne limite + 64.
        let mut decoder = FrameDecoder::new(FrameMode::EndOfMessage).with_limit(10);
        assert!(decoder.feed(b"<a/>]]>]]>xxxx").is_ok());
        assert_eq!(decoder.next(), Ok(Some(b"<a/>".to_vec())));
        assert!(decoder.feed(&[b'a'; 70]).is_ok());
    }

    // exigence: RFC6242-4.2-MUST-2
    #[test]
    fn feed_bounds_buffer() {
        let mut decoder = FrameDecoder::new(FrameMode::EndOfMessage).with_limit(10);
        assert!(decoder.feed(&[b'a'; 74]).is_ok());
        let mut other = FrameDecoder::new(FrameMode::EndOfMessage).with_limit(10);
        let denial = other.feed(&[b'a'; 75]);
        assert!(matches!(
            denial,
            Err(ConnectionError::MessageTooBig { limit: 10 })
        ));
        // Le décodeur reste en erreur.
        assert!(matches!(
            other.next(),
            Err(ConnectionError::MessageTooBig { limit: 10 })
        ));
    }

    // exigence: RFC6242-4.2-MUST-1
    #[test]
    fn terminate_and_pending_bytes() {
        let mut decoder = FrameDecoder::new(FrameMode::EndOfMessage);
        assert_eq!(decoder.pending_bytes(), 0);
        assert!(decoder.push(b"<a/>]]>]]>\r\n").is_ok());
        assert!(decoder.clone().terminate().is_ok());
        assert!(decoder.push(b"<b").is_ok());
        assert_eq!(decoder.pending_bytes(), 2);
        assert!(matches!(
            decoder.terminate(),
            Err(ConnectionError::InvalidFrame { .. })
        ));

        let mut chunks = FrameDecoder::new(FrameMode::Chunks);
        assert!(chunks.push(b"\n#2\nab\n").is_ok());
        assert!(matches!(
            chunks.terminate(),
            Err(ConnectionError::InvalidFrame { .. })
        ));
        let mut complete = FrameDecoder::new(FrameMode::Chunks);
        assert_eq!(complete.push(b"\n#2\nab\n##\n"), Ok(vec![b"ab".to_vec()]));
        assert!(complete.terminate().is_ok());
    }

    // exigence: RFC6241-8.1-MUST-5
    #[test]
    fn change_mode_no_effect_return_at_message_end() {
        let mut decoder = FrameDecoder::new(FrameMode::Chunks);
        decoder.change_mode(FrameMode::Chunks);
        assert_eq!(decoder.mode(), FrameMode::Chunks);
        assert_eq!(decoder.push(b"\n#1\na\n##\n"), Ok(vec![b"a".to_vec()]));
        decoder.change_mode(FrameMode::EndOfMessage);
        assert_eq!(decoder.mode(), FrameMode::EndOfMessage);
        assert_eq!(decoder.push(b"<b/>]]>]]>"), Ok(vec![b"<b/>".to_vec()]));
        // Au milieu d'un morceau : refusé.
        let mut middle = FrameDecoder::new(FrameMode::Chunks);
        assert!(middle.push(b"\n#5\nab").is_ok());
        middle.change_mode(FrameMode::EndOfMessage);
        assert!(matches!(
            middle.next(),
            Err(ConnectionError::InvalidFrame { .. })
        ));
    }

    // exigence: RFC6242-6-MUST-1
    #[test]
    fn fingerprint_expected_form() {
        assert!(fingerprint_well_formed(
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
        assert!(fingerprint_well_formed(
            "SHA256:aB+/0AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
        assert!(!fingerprint_well_formed(""));
        assert!(!fingerprint_well_formed("SHA256:abc"));
        assert!(!fingerprint_well_formed(
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        ));
        assert!(!fingerprint_well_formed(
            "MD5:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ));
        assert!(!fingerprint_well_formed(
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA-"
        ));
    }

    // exigence: NSO-DEVICE-HOSTKEY-03
    #[test]
    fn known_hosts_rules() {
        let Some(key) = test_key() else {
            panic!("clé de test non construite");
        };
        let openssh = key.to_openssh().unwrap_or_default();
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let pattern = "[198.51.100.7]:830";

        // Entrée avec port : retenue ; entrée sans crochets (port 22) : ignorée.
        let text = format!(
            "# commentaire\n\n[198.51.100.7]:830,autre {openssh}\n198.51.100.7 {openssh}\n[198.51.100.8]:830 {openssh}\n"
        );
        let entries = read_known_hosts(&text, pattern, "h").unwrap_or_default();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].fingerprint, fingerprint);
        assert!(!entries[0].revoked_entry);

        // @revoked : retenue, marquée.
        let revoked = read_known_hosts(&format!("@revoked {pattern} {openssh}\n"), pattern, "h");
        assert!(matches!(revoked, Ok(ref e) if e.len() == 1 && e[0].revoked_entry));

        // Hachée et @cert-authority : refus explicite.
        let hashed = read_known_hosts(&format!("|1|aaaa|bbbb {openssh}\n"), pattern, "h");
        assert!(
            matches!(hashed, Err(ConnectionError::Ssh { ref message, .. })
            if message.contains("hachées"))
        );
        let authority =
            read_known_hosts(&format!("@cert-authority {pattern} {openssh}\n"), pattern, "h");
        assert!(
            matches!(authority, Err(ConnectionError::Ssh { ref message, .. })
            if message.contains("cert-authority"))
        );
        let unknown = read_known_hosts(&format!("@autre {pattern} {openssh}\n"), pattern, "h");
        assert!(matches!(unknown, Err(ConnectionError::Ssh { .. })));

        // Clé illisible sur une entrée qui vise la cible : erreur ; ailleurs : ignorée.
        let unreadable = read_known_hosts(&format!("{pattern} ssh-ed25519 !!!\n"), pattern, "h");
        assert!(matches!(unreadable, Err(ConnectionError::Ssh { .. })));
        let elsewhere = read_known_hosts("[autre]:830 ssh-ed25519 !!!\n", pattern, "h");
        assert!(matches!(elsewhere, Ok(ref e) if e.is_empty()));
        // Casse du nom d'hôte ignorée.
        let letter_case = read_known_hosts(
            &format!("[HOTE.EXEMPLE]:830 {openssh}\n"),
            "[hote.exemple]:830",
            "h",
        );
        assert!(matches!(letter_case, Ok(ref e) if e.len() == 1));
    }

    // exigence: RFC6242-6-MUST-1
    #[test]
    fn policy_compares_fingerprints() {
        let Some(key) = test_key() else {
            panic!("clé de test non construite");
        };
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let other = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned();

        assert!(
            Policy::Fingerprint(fingerprint.clone())
                .verify("h", &key)
                .is_ok()
        );
        let denial = Policy::Fingerprint(other.clone()).verify("h:830", &key);
        assert!(
            matches!(denial, Err(ConnectionError::HostKeyRefused { ref host, ref fingerprint_received, ref fingerprint_expected })
            if host == "h:830" && *fingerprint_received == fingerprint && fingerprint_expected.as_deref() == Some(other.as_str()))
        );

        let entry = |e: &str, revoked_entry| KnownEntry {
            fingerprint: e.to_owned(),
            revoked_entry,
        };
        // Une seule clé sur plusieurs doit correspondre.
        let several = Policy::Known(vec![entry(&other, false), entry(&fingerprint, false)]);
        assert!(several.verify("h", &key).is_ok());
        // Révoquée : refus même si une autre entrée l'accepte.
        let revoked_entry =
            Policy::Known(vec![entry(&fingerprint, false), entry(&fingerprint, true)]);
        assert!(matches!(
            revoked_entry.verify("h", &key),
            Err(ConnectionError::HostKeyRefused { .. })
        ));
        // Hôte absent : pas d'empreinte attendue.
        let absent = Policy::Known(Vec::new());
        assert!(matches!(
            absent.verify("h", &key),
            Err(ConnectionError::HostKeyRefused {
                fingerprint_expected: None,
                ..
            })
        ));
        // Autres clés seulement : l'empreinte d'une des clés attendues.
        let others = Policy::Known(vec![entry(&other, false)]);
        assert!(matches!(
            others.verify("h", &key),
            Err(ConnectionError::HostKeyRefused { fingerprint_expected: Some(ref a), .. }) if *a == other
        ));
    }

    // exigence: RFC6242-6-MUST-1
    #[tokio::test]
    async fn invalid_target_rejected_before_network() {
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            "u",
            Authentication::Password(Secret::new("x".to_owned())),
            HostVerification::Fingerprint("vide".to_owned()),
        );
        // Port fermé : si le réseau était tenté, l'erreur serait `Network`.
        target.port = 1;
        let malformed = TransportNetconf::connect_ssh(&target, short_timeouts()).await;
        assert!(matches!(
            malformed.err().as_ref().map(ConnectionError::cause),
            Some(ConnectionError::Ssh { message, .. }) if message.contains("mal formée")
        ));
        target.verification = HostVerification::KnownFile("/nos-inexistant/known_hosts".into());
        let unreadable = TransportNetconf::connect_ssh(&target, short_timeouts()).await;
        assert!(matches!(
            unreadable.err().as_ref().map(ConnectionError::cause),
            Some(ConnectionError::Io { .. })
        ));
        target.verification = HostVerification::Fingerprint(
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        );
        target.authentication = Authentication::Key {
            path: "/nos-inexistant/cle".into(),
            phrase: None,
        };
        let by_key = TransportNetconf::connect_ssh(&target, short_timeouts()).await;
        let error = by_key.err();
        assert!(matches!(
            error.as_ref().map(ConnectionError::cause),
            Some(ConnectionError::Ssh { message, .. }) if message.contains("clé non disponible")
        ));
        assert!(matches!(
            error,
            Some(ConnectionError::Operation { ref operation, .. }) if operation == "connexion"
        ));
    }

    // exigence: RFC6242-4.3-MUST-1
    #[tokio::test]
    async fn send_rejects_empty_message_and_separator() {
        let (client, _pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::on_flow(client, short_timeouts());
        assert!(matches!(
            transport.send(b"").await,
            Err(ConnectionError::InvalidFrame { .. })
        ));
        assert!(matches!(
            transport.send(b"<a/>").await,
            Err(ConnectionError::ClosedSession)
        ));
        let (client, _pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::on_flow(client, short_timeouts());
        assert!(matches!(
            transport.send(b"<a>]]>]]></a>").await,
            Err(ConnectionError::InvalidFrame { .. })
        ));
        // En mode morceaux, le séparateur est une donnée comme une autre.
        let (client, _pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::on_flow(client, short_timeouts());
        transport.pass_chunks();
        assert!(transport.send(b"<a>]]>]]></a>").await.is_ok());
    }

    // exigence: RFC6242-4.2-MUST-1
    #[tokio::test]
    async fn receive_end_of_flow() {
        // Entre deux messages : session fermée.
        let (client, mut pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::on_flow(client, short_timeouts());
        assert!(pair.write_all(b"<a/>]]>]]>").await.is_ok());
        drop(pair);
        assert_eq!(transport.receive().await, Ok(b"<a/>".to_vec()));
        assert_eq!(
            transport.receive().await,
            Err(ConnectionError::ClosedSession)
        );
        // Au milieu d'un message : trame invalide.
        let (client, mut pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::on_flow(client, short_timeouts());
        assert!(pair.write_all(b"<a/").await.is_ok());
        drop(pair);
        assert!(matches!(
            transport.receive().await,
            Err(ConnectionError::InvalidFrame { .. })
        ));
    }

    // exigence: RFC6241-8.1-MUST-1
    #[tokio::test]
    async fn inactivity_timeout_relaunched_each_byte() {
        let (client, mut pair) = tokio::io::duplex(1024);
        let mut transport = TransportNetconf::on_flow(client, short_timeouts());
        let writer = tokio::spawn(async move {
            // Au total plus long que le délai (400 ms), mais jamais 400 ms sans octet.
            for chunk in [&b"<a"[..], b"/>", b"]]>", b"]]>"] {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let _ = pair.write_all(chunk).await;
            }
            pair
        });
        assert_eq!(transport.receive().await, Ok(b"<a/>".to_vec()));
        let _pair = writer.await;
        // Rien n'arrive plus : le délai expire avec l'opération courante.
        transport.current_operation("get-config");
        assert!(matches!(
            transport.receive().await,
            Err(ConnectionError::TimeoutExceeded { ref operation, duration })
                if operation == "get-config" && duration == Duration::from_millis(400)
        ));
    }

    // exigence: BRIEF-SEC-1
    #[tokio::test]
    async fn network_error_named_device() {
        let (client, pair) = tokio::io::duplex(1024);
        drop(pair);
        let mut transport = TransportNetconf::on_flow(client, short_timeouts()).with_name("pe1");
        assert_eq!(transport.name(), "pe1");
        assert_eq!(transport.timeouts(), short_timeouts());
        let send = transport.send(b"<a/>").await;
        assert!(matches!(send, Err(ConnectionError::Network { ref host, .. }) if host == "pe1"));
        assert!(transport.close().await.is_ok());
    }
}
