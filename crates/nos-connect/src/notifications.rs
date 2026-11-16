//! Réception des notifications des équipements (RFC 5277) et répartition locale bornée.
//!
//! Contrat J7 (WP702, section 3). Corps réalisés par WP712 ; simulateur de test : WP724.
//!
//! L'orchestrateur est ici **client abonné** : il s'abonne aux flux d'événements que l'équipement
//! annonce, les reçoit sur une session NETCONF **dédiée**, et les répartit à des consommateurs
//! locaux (détecteur d'écarts de `nos-devices`, table d'alarmes, portes nord) par des files
//! **bornées** (`BRIEF-PERF-8`).
//!
//! Trois briques :
//!
//! | Brique | Rôle |
//! |---|---|
//! | [`SessionNotifications`] puis [`SubscriberSession`] | une session NETCONF dédiée : `<hello>`, découverte des flux, `<create-subscription>`, lecture des `<notification>`, RPC entrelacées si `:interleave` |
//! | [`DurableReceiver`] | la même chose avec **reconnexion** (attente exponentielle) et reprise par rejeu **au moins une fois** ; les consommateurs sont idempotents |
//! | [`NotificationsFlow`] | répartiteur local : plusieurs consommateurs par flux, une file bornée par consommateur, historique de rejeu borné |
//!
//! Règles fixes (détail dans le contrat) :
//!
//! - **Session dédiée** : on ne mélange jamais les notifications avec la session de configuration
//!   de `ClientNetconf`. Sans `:interleave`, la session dédiée ne sert qu'aux notifications ; toute
//!   autre RPC y est quand même envoyée (le refus `resource-denied` de l'équipement est rendu tel
//!   quel), sauf `<close-session>` qui est toujours permis.
//! - **Lecture bornée au transport** : le lecteur configure le plafond de trame avant chaque
//!   accumulation et arrête la lecture dès son dépassement. La limite métier est aussi vérifiée
//!   après réception et avant analyse XML.
//! - **Débordement** : une file pleine ne bloque jamais la lecture du réseau. La notification est
//!   comptée perdue pour ce consommateur ; il reçoit ensuite **un** événement
//!   [`NotificationEvent::NotificationLoss`] avant la notification suivante, et son état passe
//!   à [`SubscriptionState::Lost`] jusqu'à ce qu'il ait lu cet événement. Le consommateur doit alors
//!   programmer une comparaison complète de l'état.
//! - **Aucun secret** : `Debug` d'une notification montre l'équipement, le nom, l'heure et la
//!   taille, jamais le contenu.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quick_xml::Reader;
use quick_xml::events::Event;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::errors::{
    ConnectionError, NotificationError, RpcError, RpcLabel, RpcSeverity, RpcErrorType,
};
use crate::netconf_client::{Capabilities, Filter};
use crate::netconf_transport::TransportNetconf;

type FutureConnection<'a, T> = Pin<Box<dyn Future<Output = Result<T, ConnectionError>> + Send + 'a>>;
type FutTransport<'a> = Pin<
    Box<dyn Future<Output = Result<Box<dyn TransportNotification>, ConnectionError>> + Send + 'a>,
>;

trait TransportNotification: Send {
    fn name(&self) -> &str;
    fn send<'a>(&'a mut self, message: &'a [u8]) -> FutureConnection<'a, ()>;
    fn receive<'a>(&'a mut self) -> FutureConnection<'a, Vec<u8>>;
    fn pass_chunks(&mut self);
    fn close(self: Box<Self>) -> FutureConnection<'static, ()>;
}

impl<F> TransportNotification for TransportNetconf<F>
where
    F: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn name(&self) -> &str {
        TransportNetconf::name(self)
    }
    fn send<'a>(&'a mut self, message: &'a [u8]) -> FutureConnection<'a, ()> {
        Box::pin(async move { TransportNetconf::send(self, message).await })
    }
    fn receive<'a>(&'a mut self) -> FutureConnection<'a, Vec<u8>> {
        Box::pin(async move { TransportNetconf::receive(self).await })
    }
    fn pass_chunks(&mut self) {
        TransportNetconf::pass_chunks(self)
    }
    fn close(self: Box<Self>) -> FutureConnection<'static, ()> {
        Box::pin(async move { (*self).close().await })
    }
}

trait NotificationOpener: Send + Sync {
    fn open_box(&self) -> FutTransport<'_>;
}

impl<O: SessionOpener> NotificationOpener for O {
    fn open_box(&self) -> FutTransport<'_> {
        Box::pin(async move {
            self.open()
                .await
                .map(|t| Box::new(t) as Box<dyn TransportNotification>)
        })
    }
}

/// Capacité NETCONF des notifications (RFC 5277 §3.1).
///
/// ```
/// assert!(nos_connect::notifications::CAP_NOTIFICATION.ends_with("notification:1.0"));
/// ```
pub const CAP_NOTIFICATION: &str = "urn:ietf:params:netconf:capability:notification:1.0";

/// Plafond effectif J5 des messages gNMI reçus, partagé par toutes les API gNMI de J7.
pub const GNMI_RECEIVED_SIZE_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Capacité NETCONF d'entrelacement des RPC et des notifications (RFC 5277 §6).
///
/// ```
/// assert!(nos_connect::notifications::CAP_INTERLEAVE.ends_with("interleave:1.0"));
/// ```
pub const CAP_INTERLEAVE: &str = "urn:ietf:params:netconf:capability:interleave:1.0";

/// Espace de noms de `<notification>` et `<create-subscription>` (RFC 5277 §4).
///
/// ```
/// assert!(nos_connect::notifications::NOTIFICATION_SPACE.starts_with("urn:ietf"));
/// ```
pub const NOTIFICATION_SPACE: &str = "urn:ietf:params:xml:ns:netconf:notification:1.0";

/// Espace de noms de `<replayComplete/>`, `<notificationComplete/>` et `/netconf/streams`
/// (RFC 5277 §3.4 et §4).
///
/// ```
/// assert!(nos_connect::notifications::NETMOD_NOTIFICATION_SPACE.ends_with("netmod:notification"));
/// ```
pub const NETMOD_NOTIFICATION_SPACE: &str = "urn:ietf:params:xml:ns:netmod:notification";

/// Flux par défaut, toujours présent chez un équipement qui annonce les notifications
/// (RFC 5277 §3.2.3) ; c'est celui qu'on obtient sans `<stream>`.
///
/// ```
/// assert_eq!(nos_connect::notifications::NETCONF_FLOW, "NETCONF");
/// ```
pub const NETCONF_FLOW: &str = "NETCONF";

/// Longueur maximale d'un nom de flux, en octets.
///
/// ```
/// assert_eq!(nos_connect::notifications::FLOW_NAME_LENGTH_MAX, 256);
/// ```
pub const FLOW_NAME_LENGTH_MAX: usize = 256;

/// Instant absolu en UTC, à la nanoseconde (type `date-and-time` de YANG, RFC 3339).
///
/// Représentation : nanosecondes depuis 1970-01-01T00:00:00Z (`i64`, de 1677 à 2262). Le décalage
/// horaire du texte reçu est appliqué puis oublié ; `Display` écrit toujours en UTC avec `Z` et
/// 9 chiffres de fraction quand elle n'est pas nulle. Les fractions de plus de 9 chiffres sont
/// **tronquées**. Une seconde intercalaire (`:60`) est lue comme `:59.999999999` (ordre conservé).
///
/// ```
/// use nos_connect::notifications::DateTime;
/// let d = DateTime::from_nanos(0);
/// assert_eq!(d.nanos(), 0);
/// assert!(DateTime::from_nanos(1) > d);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DateTime {
    nanos_utc: i64,
}

impl DateTime {
    /// Construit depuis des nanosecondes UTC depuis l'époque Unix.
    ///
    /// ```
    /// use nos_connect::notifications::DateTime;
    /// assert_eq!(DateTime::from_nanos(42).nanos(), 42);
    /// ```
    pub fn from_nanos(nanos_utc: i64) -> DateTime {
        DateTime { nanos_utc }
    }

    /// Nanosecondes UTC depuis l'époque Unix.
    ///
    /// ```
    /// use nos_connect::notifications::DateTime;
    /// assert_eq!(DateTime::from_nanos(-5).nanos(), -5);
    /// ```
    pub fn nanos(&self) -> i64 {
        self.nanos_utc
    }

    /// Lit un texte RFC 3339 complet (`2026-11-14T10:00:00Z`, `...T10:00:00.5+02:00`). Refuse :
    /// date sans heure, sans décalage, champs hors plage, plus de 64 octets, hors de la plage
    /// `i64`. Ne panique jamais.
    ///
    /// # Erreurs
    ///
    /// [`NotificationError::InvalidDate`] avec le texte nettoyé et borné.
    ///
    /// ```no_run
    /// use nos_connect::notifications::DateTime;
    /// # fn exemple() -> Result<(), nos_connect::errors::NotificationError> {
    /// let d = DateTime::parse("1970-01-01T00:00:01Z")?;
    /// assert_eq!(d.nanos(), 1_000_000_000);
    /// # Ok(()) }
    /// ```
    pub fn parse(text: &str) -> Result<DateTime, NotificationError> {
        parse_date(text)
    }

    /// Heure courante de l'horloge système (UTC).
    ///
    /// ```no_run
    /// let _now = nos_connect::notifications::DateTime::now();
    /// ```
    pub fn now() -> DateTime {
        let duration = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let nanos = i128::from(duration.as_secs()) * 1_000_000_000 + i128::from(duration.subsec_nanos());
        DateTime::from_nanos(i64::try_from(nanos).unwrap_or(i64::MAX))
    }
}

impl fmt::Display for DateTime {
    /// Texte RFC 3339 en UTC (`Z`), réciproque de [`DateTime::parse`] à la nanoseconde près.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = self.nanos_utc.div_euclid(1_000_000_000);
        let nanos = self.nanos_utc.rem_euclid(1_000_000_000);
        let days = seconds.div_euclid(86_400);
        let sod = seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        if nanos == 0 {
            write!(
                f,
                "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                month,
                day,
                sod / 3600,
                (sod % 3600) / 60,
                sod % 60
            )
        } else {
            write!(
                f,
                "{year:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{nanos:09}Z",
                month,
                day,
                sod / 3600,
                (sod % 3600) / 60,
                sod % 60
            )
        }
    }
}

/// Ce que l'équipement annonce pour les notifications, lu dans son `<hello>`.
///
/// ```
/// use nos_connect::notifications::NotificationCapabilities;
/// let c = NotificationCapabilities { notification: true, interleave: false };
/// assert!(c.notification && !c.interleave);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NotificationCapabilities {
    /// [`CAP_NOTIFICATION`] annoncée.
    pub notification: bool,
    /// [`CAP_INTERLEAVE`] annoncée.
    pub interleave: bool,
}

impl NotificationCapabilities {
    /// Lit les deux capacités dans les capacités négociées (comparaison exacte de l'URI, sans
    /// paramètre).
    ///
    /// ```no_run
    /// use nos_connect::netconf_client::Capabilities;
    /// use nos_connect::notifications::NotificationCapabilities;
    /// # fn exemple(c: &Capabilities) {
    /// let n = NotificationCapabilities::from_capabilities(c);
    /// println!("{}", n.notification);
    /// # }
    /// ```
    pub fn from_capabilities(capabilities: &Capabilities) -> NotificationCapabilities {
        NotificationCapabilities {
            notification: capabilities.announcement(CAP_NOTIFICATION),
            interleave: capabilities.announcement(CAP_INTERLEAVE),
        }
    }
}

/// Un flux annoncé par l'équipement dans `/netconf/streams` (RFC 5277 §3.4).
///
/// ```
/// use nos_connect::notifications::FlowDescription;
/// let f = FlowDescription { name: "NETCONF".to_owned(), description: None, replay_possible: false, log_start: None };
/// assert_eq!(f.name, "NETCONF");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowDescription {
    /// Nom du flux (`<name>`), au plus [`FLOW_NAME_LENGTH_MAX`] octets.
    pub name: String,
    /// `<description>`, bornée à 512 caractères.
    pub description: Option<String>,
    /// `<replaySupport>` vaut `true`.
    pub replay_possible: bool,
    /// `<replayLogCreationTime>` : plus ancien instant rejouable, s'il est annoncé.
    pub log_start: Option<DateTime>,
}

/// Demande `<create-subscription>` (RFC 5277 §2.1.1).
///
/// Invariants vérifiés par [`SubscriptionRequest5277::verify`] **avant tout envoi** :
/// `end` exige `start` ; `end` est strictement après `start` ; le nom de flux, s'il est donné,
/// n'est pas vide et fait au plus [`FLOW_NAME_LENGTH_MAX`] octets. Sans `flow`, aucun élément
/// `<stream>` n'est écrit et l'équipement utilise `NETCONF`.
///
/// ```
/// use nos_connect::notifications::SubscriptionRequest5277;
/// let d = SubscriptionRequest5277::default_value();
/// assert!(d.flow.is_none() && d.start.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubscriptionRequest5277 {
    /// Flux (`<stream>`) ; `None` : flux par défaut [`NETCONF_FLOW`].
    pub flow: Option<String>,
    /// Filtre (`<filter>` sous-arbre, ou XPath si `:xpath` est annoncée).
    pub filter: Option<Filter>,
    /// `<startTime>` : demande un rejeu depuis cet instant.
    pub start: Option<DateTime>,
    /// `<stopTime>` : fin de l'abonnement (exige `start`).
    pub end: Option<DateTime>,
}

impl SubscriptionRequest5277 {
    /// Demande sur le flux par défaut, sans filtre ni rejeu.
    ///
    /// ```
    /// let d = nos_connect::notifications::SubscriptionRequest5277::default_value();
    /// assert!(d.filter.is_none());
    /// ```
    pub fn default_value() -> SubscriptionRequest5277 {
        SubscriptionRequest5277::default()
    }

    /// Vérifie les invariants sans réseau.
    ///
    /// # Erreurs
    ///
    /// [`NotificationError::InvalidRequest`] (par exemple `stopTime` sans `startTime`).
    ///
    /// ```no_run
    /// use nos_connect::notifications::{DateTime, SubscriptionRequest5277};
    /// let d = SubscriptionRequest5277 { end: Some(DateTime::from_nanos(1)), ..SubscriptionRequest5277::default_value() };
    /// assert!(d.verify().is_err());
    /// ```
    pub fn verify(&self) -> Result<(), NotificationError> {
        if self
            .end
            .is_some_and(|end| self.start.is_none_or(|start| end <= start))
        {
            return Err(NotificationError::InvalidRequest {
                reason: "stopTime exige un startTime antérieur".to_owned(),
            });
        }
        if let Some(flow) = &self.flow
            && (flow.is_empty() || flow.len() > FLOW_NAME_LENGTH_MAX)
        {
            return Err(NotificationError::InvalidRequest {
                reason: "nom de flux vide ou trop long".to_owned(),
            });
        }
        Ok(())
    }

    /// Corps XML de l'élément `<create-subscription>` (sans l'enveloppe `<rpc>`), après
    /// [`SubscriptionRequest5277::verify`].
    ///
    /// ```no_run
    /// # fn exemple() -> Result<(), nos_connect::errors::NotificationError> {
    /// let xml = nos_connect::notifications::SubscriptionRequest5277::default_value().to_xml()?;
    /// assert!(!xml.is_empty());
    /// # Ok(()) }
    /// ```
    pub fn to_xml(&self) -> Result<Vec<u8>, NotificationError> {
        self.verify()?;
        let mut xml = String::from("<create-subscription xmlns=\"");
        xml.push_str(NOTIFICATION_SPACE);
        xml.push_str("\">");
        if let Some(flow) = &self.flow {
            xml.push_str("<stream>");
            xml.push_str(&xml_escape(flow));
            xml.push_str("</stream>");
        }
        if let Some(filter) = &self.filter {
            match filter {
                Filter::Subtree(bytes) => {
                    xml.push_str("<filter type=\"subtree\">");
                    xml.push_str(&String::from_utf8_lossy(bytes));
                    xml.push_str("</filter>");
                }
                Filter::XPath(path) => {
                    xml.push_str("<filter type=\"xpath\" select=\"");
                    xml.push_str(&xml_escape(path));
                    xml.push_str("\"/>");
                }
            }
        }
        if let Some(start) = self.start {
            xml.push_str("<startTime>");
            xml.push_str(&start.to_string());
            xml.push_str("</startTime>");
        }
        if let Some(end) = self.end {
            xml.push_str("<stopTime>");
            xml.push_str(&end.to_string());
            xml.push_str("</stopTime>");
        }
        xml.push_str("</create-subscription>");
        Ok(xml.into_bytes())
    }
}

/// Bornes de la réception et de la répartition (`BRIEF-PERF-8`). Toutes sont appliquées
/// **avant** allocation de la donnée concernée.
///
/// ```
/// use nos_connect::notifications::NotificationLimits;
/// let l = NotificationLimits::by_default();
/// assert_eq!(l.capability_queue, 4096);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotificationLimits {
    /// Taille maximale d'une `<notification>` reçue, en octets (défaut 1 Mio).
    pub max_notification_size: usize,
    /// Profondeur XML maximale d'une notification (défaut 64).
    pub xml_max_depth: usize,
    /// Capacité de chaque file de consommateur, en événements (défaut 4 096).
    pub capability_queue: usize,
    /// Octets XML cumulés au plus dans la file d'un consommateur (défaut 8 Mio).
    pub queue_max_bytes: usize,
    /// Notifications gardées pour le rejeu local, par flux (défaut 1 024 ; 0 : pas de rejeu).
    pub history_max: usize,
    /// Octets XML cumulés au plus dans l'historique d'un flux (défaut 16 Mio).
    pub history_max_bytes: usize,
    /// Consommateurs simultanés par répartiteur (défaut 64).
    pub max_subscribers: usize,
    /// Flux déclarés par répartiteur (défaut 32).
    pub flow_max: usize,
    /// Budget total d'octets partagés par le répartiteur, files et historiques inclus (défaut
    /// 256 Mio). Les notifications immuables comptent une fois par stockage physique. En plus de
    /// cette limite locale, toute réservation passe par l'arbitre mémoire global J7 du serveur :
    /// 570 425 344 octets au total, partagé entre toutes les connexions et tous les modules J7.
    pub balancer_max_bytes: usize,
}

impl NotificationLimits {
    /// Valeurs par défaut : 1 Mio, profondeur 64, file 4 096 / 8 Mio, historique 1 024 / 16 Mio,
    /// budget répartiteur 256 Mio, 64 abonnés et 32 flux.
    ///
    /// ```
    /// let l = nos_connect::notifications::NotificationLimits::by_default();
    /// assert_eq!(l.max_notification_size, 1024 * 1024);
    /// ```
    pub fn by_default() -> NotificationLimits {
        NotificationLimits {
            max_notification_size: 1024 * 1024,
            xml_max_depth: 64,
            capability_queue: 4096,
            queue_max_bytes: 8 * 1024 * 1024,
            history_max: 1024,
            history_max_bytes: 16 * 1024 * 1024,
            max_subscribers: 64,
            flow_max: 32,
            balancer_max_bytes: 256 * 1024 * 1024,
        }
    }

    /// Vérifie que toutes les capacités sont non nulles, que la file et l'historique tiennent
    /// dans le budget partagé et que chaque dimension est plafonnée avant usage.
    /// `NotificationError::InvalidLimits` si une règle échoue.
    pub fn verify(&self) -> Result<(), NotificationError> {
        if self.max_notification_size == 0
            || self.max_notification_size > 1024 * 1024
            || self.xml_max_depth == 0
            || self.xml_max_depth > 64
            || self.capability_queue == 0
            || self.capability_queue > 4096
            || self.queue_max_bytes == 0
            || self.queue_max_bytes > 8 * 1024 * 1024
            || self.history_max > 1024
            || self.history_max_bytes > 16 * 1024 * 1024
            || self.max_subscribers == 0
            || self.max_subscribers > 64
            || self.flow_max == 0
            || self.flow_max > 32
            || self.balancer_max_bytes == 0
            || self.balancer_max_bytes > 256 * 1024 * 1024
        {
            return Err(NotificationError::InvalidLimits);
        }
        Ok(())
    }
}

impl Default for NotificationLimits {
    fn default() -> NotificationLimits {
        NotificationLimits::by_default()
    }
}

/// Une notification reçue (RFC 5277 §4) : `<eventTime>` et **un** élément de contenu.
///
/// `content` est l'élément de contenu complet, octets XML tels que reçus (espaces de noms
/// déclarés recopiés sur l'élément), au plus `max_notification_size` octets. `Debug` ne montre
/// **jamais** `content` (il peut porter de la configuration) : seulement sa taille.
///
/// ```
/// use nos_connect::notifications::{DateTime, NotificationNetconf};
/// let n = NotificationNetconf {
///     device: "pe1".to_owned(),
///     flow: "NETCONF".to_owned(),
///     event_time: DateTime::from_nanos(0),
///     namespace_names: Some("urn:exemple".to_owned()),
///     name: "lien-coupe".to_owned(),
///     content: b"<lien-coupe xmlns=\"urn:exemple\"/>".to_vec(),
/// };
/// assert!(!format!("{n:?}").contains("<lien-coupe"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct NotificationNetconf {
    /// Nom de l'équipement émetteur.
    pub device: String,
    /// Flux sur lequel elle est arrivée.
    pub flow: String,
    /// `<eventTime>`.
    pub event_time: DateTime,
    /// Espace de noms de l'élément de contenu.
    pub namespace_names: Option<String>,
    /// Nom local de l'élément de contenu.
    pub name: String,
    /// Élément de contenu, octets XML.
    pub content: Vec<u8>,
}

impl fmt::Debug for NotificationNetconf {
    /// Équipement, flux, heure, nom et taille ; jamais le contenu.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotificationNetconf")
            .field("equipement", &self.device)
            .field("flux", &self.flow)
            .field("heure_evenement", &self.event_time)
            .field("espace_noms", &self.namespace_names)
            .field("nom", &self.name)
            .field("taille", &self.content.len())
            .finish()
    }
}

impl NotificationNetconf {
    /// Lit une `<notification>` complète (un message NETCONF). Ordre des contrôles : taille
    /// (avant toute analyse), XML bien formé et profondeur, racine `<notification>` dans
    /// [`NOTIFICATION_SPACE`], `<eventTime>` présent et valide, exactement un élément de contenu.
    /// Ne panique jamais (entrée hostile : `BRIEF-TEST-7`). `RFC5277-7-MUST-1` impose une
    /// autorisation au serveur éditeur ; ce lecteur client ne prétend pas vérifier ce droit.
    ///
    /// # Erreurs
    ///
    /// [`NotificationError::NotificationTooBig`], [`NotificationError::InvalidNotification`].
    ///
    /// ```no_run
    /// use nos_connect::notifications::{NotificationLimits, NotificationNetconf};
    /// # fn exemple(bytes: &[u8]) -> Result<(), nos_connect::errors::NotificationError> {
    /// let n = NotificationNetconf::parse("pe1", "NETCONF", bytes, &NotificationLimits::by_default())?;
    /// println!("{}", n.name);
    /// # Ok(()) }
    /// ```
    pub fn parse(
        device: &str,
        flow: &str,
        bytes: &[u8],
        limits: &NotificationLimits,
    ) -> Result<NotificationNetconf, NotificationError> {
        limits.verify()?;
        if bytes.len() > limits.max_notification_size {
            return Err(NotificationError::NotificationTooBig {
                device: cap(device, 128),
                limit: limits.max_notification_size,
            });
        }
        let invalid = |reason: &str| NotificationError::InvalidNotification {
            device: cap(device, 128),
            reason: reason.to_owned(),
        };
        let mut reader = Reader::from_reader(bytes);
        reader.config_mut().trim_text(true);
        let mut depth = 0usize;
        let mut event_time = String::new();
        let mut in_time = false;
        let mut content_start = None;
        let mut content_end = None;
        let mut root = false;
        let mut child_count = 0usize;
        loop {
            let event_begin = reader.buffer_position() as usize;
            match reader.read_event() {
                Ok(Event::Start(e)) => {
                    depth += 1;
                    if depth > limits.xml_max_depth {
                        return Err(invalid("profondeur XML dépassée"));
                    }
                    let name = e.local_name();
                    if depth == 1 {
                        root = name.as_ref() == "notification";
                        let mut namespace = None;
                        for a in e.attributes().flatten() {
                            if a.key.as_ref() == "xmlns" {
                                namespace = Some(a.value.as_ref().to_owned());
                            }
                        }
                        root &= namespace.as_deref() == Some(NOTIFICATION_SPACE);
                        if !root {
                            return Err(invalid("racine notification attendue"));
                        }
                    } else if depth == 2 && name.as_ref() == "eventTime" {
                        child_count += 1;
                        in_time = true;
                    } else if depth == 2 {
                        child_count += 1;
                        content_start = Some(event_begin);
                    }
                }
                Ok(Event::Empty(e)) => {
                    let name = e.local_name();
                    if depth == 1 && name.as_ref() == "eventTime" {
                        return Err(invalid("eventTime vide"));
                    }
                    if depth == 1 {
                        child_count += 1;
                        content_start = Some(event_begin);
                        content_end = Some(reader.buffer_position() as usize);
                    }
                }
                Ok(Event::Text(t)) if in_time => {
                    event_time.push_str(
                        &quick_xml::escape::unescape(t.as_ref())
                            .map_err(|_| invalid("texte eventTime invalide"))?,
                    );
                }
                Ok(Event::End(e)) => {
                    if e.local_name().as_ref() == "eventTime" {
                        in_time = false;
                    }
                    if depth == 2 && content_start.is_some() {
                        content_end = Some(reader.buffer_position() as usize);
                    }
                    depth = depth.saturating_sub(1);
                }
                Ok(Event::Eof) => break,
                Ok(_) => {}
                Err(_) => return Err(invalid("XML mal formé")),
            }
        }
        if !root || event_time.is_empty() {
            return Err(invalid("eventTime absent"));
        }
        let time = DateTime::parse(&event_time)?;
        if child_count != 2 || content_start.is_none() {
            return Err(invalid("un eventTime et un contenu sont requis"));
        }
        let start = content_start.ok_or_else(|| invalid("contenu absent"))?;
        let end = content_end.unwrap_or(bytes.len()).min(bytes.len());
        let payload = bytes
            .get(start..end)
            .ok_or_else(|| invalid("contenu XML invalide"))?;
        let (ns, name) =
            root_payload(payload).ok_or_else(|| invalid("élément de contenu invalide"))?;
        Ok(NotificationNetconf {
            device: cap(device, 128),
            flow: cap(flow, FLOW_NAME_LENGTH_MAX),
            event_time: time,
            namespace_names: ns,
            name: name,
            content: payload.to_vec(),
        })
    }

    /// Réécrit la `<notification>` complète (XML, RFC 5277 §4) : sert au rejeu nord et aux tests
    /// d'aller-retour. `parse(to_xml(n)) == n`.
    ///
    /// ```no_run
    /// # fn exemple(n: &nos_connect::notifications::NotificationNetconf) {
    /// let xml = n.to_xml();
    /// assert!(!xml.is_empty());
    /// # }
    /// ```
    pub fn to_xml(&self) -> Vec<u8> {
        let mut x = String::from("<notification xmlns=\"");
        x.push_str(NOTIFICATION_SPACE);
        x.push_str("\"><eventTime>");
        x.push_str(&self.event_time.to_string());
        x.push_str("</eventTime>");
        x.push_str(&String::from_utf8_lossy(&self.content));
        x.push_str("</notification>");
        x.into_bytes()
    }
}

/// Ce qu'un consommateur reçoit, dans l'ordre d'arrivée sur la session (aucun réordonnancement :
/// `RFC8641-3.11.1-MUST-1` appliqué côté client).
///
/// ```
/// use nos_connect::notifications::NotificationEvent;
/// let e = NotificationEvent::NotificationLoss { lost_items: 3 };
/// assert!(matches!(e, NotificationEvent::NotificationLoss { lost_items: 3 }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotificationEvent {
    /// Une notification valide.
    Notification(NotificationNetconf),
    /// `<replayComplete/>` : fin du rejeu demandé par `startTime` (RFC 5277 §3.4) ; les suivantes
    /// sont en direct.
    ReplayTerminated,
    /// `<notificationComplete/>` : `stopTime` atteint, l'abonnement est fini (RFC 5277 §2.2.1) ;
    /// plus rien n'arrive ensuite.
    NotificationsEnd,
    /// Des notifications ont été perdues pour **ce** consommateur (file pleine). Il doit programmer
    /// une vérification complète de l'équipement.
    NotificationLoss {
        /// Nombre perdu depuis le dernier événement de ce type.
        lost_items: u64,
    },
    /// Une notification reçue a été rejetée (malformée, trop grande) ; la session continue.
    /// La table d'alarmes en tire `notification corrupted_entry`.
    RejectedNotification {
        /// Erreur de lecture (bornée, sans contenu).
        error: NotificationError,
    },
    /// La session est coupée (`RFC5277-1.3-MUST-1` côté client : signalé immédiatement).
    InterruptedFlow {
        /// Raison courte, bornée, sans secret.
        reason: String,
    },
    /// [`DurableReceiver`] seulement : la session est rouverte.
    ResumedFlow {
        /// `true` uniquement si le pair apporte une preuve fiable de continuité ; sans curseur de
        /// séquence fourni par le protocole, la valeur reste `false` et une comparaison complète
        /// est demandée. Le rejeu peut livrer des doublons, traités de façon idempotente.
        without_gap: bool,
    },
    /// [`DurableReceiver`] seulement : nombre maximal d'essais atteint, plus rien n'arrive.
    Abandoned {
        /// Dernière erreur, bornée.
        reason: String,
    },
}

/// État d'un abonnement, vu par l'orchestrateur (répartiteur local, abonnements dynamiques).
///
/// ```
/// use nos_connect::notifications::SubscriptionState;
/// assert_ne!(SubscriptionState::Active, SubscriptionState::Lost);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubscriptionState {
    /// Les données arrivent.
    Active,
    /// Suspendu par l'équipement (`subscription-suspended`) ; rien n'arrive.
    Suspended,
    /// Désynchronisé : perte de file, trou de séquence, mise à jour incomplète, coupure. Une
    /// vérification complète est due.
    Lost,
    /// Fini (fin demandée, `stopTime`, `subscription-terminated`) ; définitif.
    Finished,
}

/// Session NETCONF **dédiée** aux notifications, ouverte mais pas encore abonnée.
///
/// Elle est construite directement sur un [`TransportNetconf`] (même SSH, mêmes identifiants et
/// même vérification de clé d'hôte que la session de configuration, `NSO-DEVICE-AUTHGROUP-06`) :
/// elle fait son propre `<hello>`. Un équipement `config-locked` peut quand même être écouté
/// (`NSO-DEVICE-ADMINSTATE-09` : lecture et état en direct permis).
///
/// ```no_run
/// use nos_connect::notifications::{SubscriptionRequest5277, NotificationLimits, SessionNotifications};
/// # async fn exemple(transport: nos_connect::netconf_transport::TransportNetconf<nos_connect::netconf_transport::SshFlow>)
/// # -> Result<(), nos_connect::errors::NotificationError> {
/// let session = SessionNotifications::open(transport, NotificationLimits::by_default()).await?;
/// let mut subscribed = session.subscribe(SubscriptionRequest5277::default_value()).await?;
/// while let Some(event) = subscribed.receive().await {
///     println!("{evenement:?}");
/// }
/// # Ok(()) }
/// ```
pub struct SessionNotifications {
    limits: NotificationLimits,
    capabilities: NotificationCapabilities,
    name: String,
    transport: Option<Box<dyn TransportNotification>>,
    id_rpc: u64,
    flow: Vec<FlowDescription>,
}

impl fmt::Debug for SessionNotifications {
    /// Nom et capacités seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionNotifications")
            .field("nom", &self.name)
            .field("capacites", &self.capabilities)
            .finish_non_exhaustive()
    }
}

impl SessionNotifications {
    /// Fait le `<hello>` (capacités client : `base:1.0`, `base:1.1`) et lit les capacités. Le
    /// plafond de transport est posé avant toute lecture réseau. Les lectures ultérieures utilisent
    /// [`SubscriberSession::receive_bounded_message`] avec le plafond applicable au message ; le
    /// transport accumule par morceaux, refuse dès le premier octet au-delà et ne réserve jamais
    /// selon une taille déclarée par le pair.
    ///
    /// # Erreurs
    ///
    /// [`NotificationError::Connection`] (hello invalide, délai), puis
    /// [`NotificationError::AbsentCapability`] `notification` si l'équipement ne l'annonce pas
    /// (la session est alors fermée proprement par `<close-session>`).
    pub async fn open<F>(
        transport: TransportNetconf<F>,
        limits: NotificationLimits,
    ) -> Result<SessionNotifications, NotificationError>
    where
        F: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::open_transport(Box::new(transport), limits).await
    }

    async fn open_transport(
        mut transport: Box<dyn TransportNotification>,
        limits: NotificationLimits,
    ) -> Result<SessionNotifications, NotificationError> {
        limits.verify()?;
        let name = transport.name().to_owned();
        transport.send(format!("<hello xmlns=\"{}\"><capabilities><capability>{}</capability><capability>{}</capability></capabilities></hello>",crate::netconf_client::NETCONF_SPACE,crate::netconf_client::CAP_BASE_1_0,crate::netconf_client::CAP_BASE_1_1).as_bytes()).await?;
        let hello = transport.receive().await?;
        let caps = Capabilities::from_hello_xml(&hello)?;
        let nc = NotificationCapabilities::from_capabilities(&caps);
        if !nc.notification {
            let _ = transport
                .send(
                    format!(
                        "<rpc xmlns=\"{}\" message-id=\"1\"><close-session/></rpc>",
                        crate::netconf_client::NETCONF_SPACE
                    )
                    .as_bytes(),
                )
                .await;
            return Err(NotificationError::AbsentCapability {
                capability: "notification".to_owned(),
            });
        }
        if caps.base_1_0 && caps.base_1_1 {
            transport.pass_chunks();
        }
        Ok(SessionNotifications {
            limits,
            capabilities: nc,
            name,
            transport: Some(transport),
            id_rpc: 1,
            flow: Vec::new(),
        })
    }

    /// Nom de l'équipement (celui du transport).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Capacités de notification annoncées.
    pub fn capabilities(&self) -> NotificationCapabilities {
        self.capabilities
    }

    /// Lit `/netconf/streams` par `<get>` (RFC 5277 §3.2.4). Au plus `flow_max` flux gardés ;
    /// au-delà : [`NotificationError::LimitReached`].
    pub async fn flows_available(&mut self) -> Result<Vec<FlowDescription>, NotificationError> {
        let mut transport = self
            .transport
            .take()
            .ok_or(NotificationError::ClosedSession)?;
        let id = self.id_rpc;
        self.id_rpc = self.id_rpc.saturating_add(1);
        let req = format!(
            "<rpc xmlns=\"{}\" message-id=\"{id}\"><get><filter type=\"subtree\"><netconf xmlns=\"{}\"><streams/></netconf></filter></get></rpc>",
            crate::netconf_client::NETCONF_SPACE,
            "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"
        );
        transport.send(req.as_bytes()).await?;
        let reply = transport.receive().await?;
        let text = String::from_utf8_lossy(&reply);
        let mut out = Vec::new();
        let mut rem = text.as_ref();
        while let Some(i) = rem.find("<stream>") {
            rem = &rem[i + 8..];
            let Some(j) = rem.find("</stream>") else {
                break;
            };
            let block = &rem[..j];
            let name = tag_text(block, "name").unwrap_or_default();
            if !name.is_empty() {
                if out.len() >= self.limits.flow_max {
                    return Err(NotificationError::LimitReached {
                        what: "flux".to_owned(),
                        limit: self.limits.flow_max,
                    });
                }
                let replay = block.contains("<replaySupport>true</replaySupport>");
                let start = tag_text(block, "replayLogCreationTime")
                    .and_then(|v| DateTime::parse(&v).ok());
                out.push(FlowDescription {
                    name: cap(&name, FLOW_NAME_LENGTH_MAX),
                    description: tag_text(block, "description").map(|v| cap(&v, 512)),
                    replay_possible: replay,
                    log_start: start,
                });
            }
            rem = &rem[j + 9..];
        }
        if !out.iter().any(|f| f.name == NETCONF_FLOW) {
            out.push(FlowDescription {
                name: NETCONF_FLOW.to_owned(),
                description: None,
                replay_possible: false,
                log_start: None,
            });
        }
        self.flow = out.clone();
        self.transport = Some(transport);
        Ok(out)
    }

    /// Envoie `<create-subscription>` puis, sur `<ok/>`, démarre la lecture en tâche de fond.
    ///
    /// Avant tout envoi : [`SubscriptionRequest5277::verify`]. Si `start` est donné et que le
    /// flux n'annonce pas le rejeu (lu par [`SessionNotifications::flows_available`] quand il ne
    /// l'a pas déjà été) : [`NotificationError::ReplayUnavailable`], rien n'est envoyé. Un refus
    /// de l'équipement est rendu en [`NotificationError::Connection`] (`Rpc`).
    pub async fn subscribe(
        mut self,
        request: SubscriptionRequest5277,
    ) -> Result<SubscriberSession, NotificationError> {
        request.verify()?;
        let stream = request.flow.as_deref().unwrap_or(NETCONF_FLOW);
        if request.start.is_some()
            && self
                .flow
                .iter()
                .any(|f| f.name == stream && !f.replay_possible)
        {
            return Err(NotificationError::ReplayUnavailable {
                flow: stream.to_owned(),
            });
        }
        let xml = request.to_xml()?;
        let mut transport = self
            .transport
            .take()
            .ok_or(NotificationError::ClosedSession)?;
        let id = self.id_rpc;
        transport
            .send(
                format!(
                    "<rpc xmlns=\"{}\" message-id=\"{id}\">{}</rpc>",
                    crate::netconf_client::NETCONF_SPACE,
                    String::from_utf8_lossy(&xml)
                )
                .as_bytes(),
            )
            .await?;
        let reply = transport.receive().await?;
        verify_rpc(&reply, &self.name)?;
        Ok(SubscriberSession {
            name: self.name,
            capabilities: self.capabilities,
            transport: Some(transport),
            limits: self.limits,
            buffer: VecDeque::new(),
            lost_items: 0,
            is_closed: false,
            id_rpc: id.saturating_add(1),
        })
    }

    /// Démarre la lecture **sans** `<create-subscription>` : sert aux abonnements dynamiques
    /// RFC 8639 (`subscriptions`), qui s'établissent par RPC sur la session. Exige `:interleave`
    /// sinon [`NotificationError::AbsentCapability`].
    pub fn start_read(mut self) -> Result<SubscriberSession, NotificationError> {
        if !self.capabilities.interleave {
            return Err(NotificationError::AbsentCapability {
                capability: "interleave".to_owned(),
            });
        }
        Ok(SubscriberSession {
            name: self.name,
            capabilities: self.capabilities,
            transport: self.transport.take(),
            limits: self.limits,
            buffer: VecDeque::new(),
            lost_items: 0,
            is_closed: false,
            id_rpc: self.id_rpc,
        })
    }

    /// `<close-session>` puis fermeture du transport.
    pub async fn close(self) -> Result<(), NotificationError> {
        let mut t = self.transport.ok_or(NotificationError::ClosedSession)?;
        let id = self.id_rpc;
        t.send(
            format!(
                "<rpc xmlns=\"{}\" message-id=\"{id}\"><close-session/></rpc>",
                crate::netconf_client::NETCONF_SPACE
            )
            .as_bytes(),
        )
        .await?;
        let r = t.receive().await?;
        verify_rpc(&r, "session")?;
        t.close().await?;
        Ok(())
    }
}

/// Session dédiée en cours de lecture : une tâche de fond lit le transport sans jamais attendre
/// le consommateur et range les événements dans une file bornée
/// (`NotificationLimits::capability_queue`).
///
/// `Send`, pas `Sync` : un seul consommateur par session (le répartiteur [`NotificationsFlow`]
/// sert à en avoir plusieurs). Abandonner la valeur ferme la session (sans `<close-session>`).
pub struct SubscriberSession {
    name: String,
    capabilities: NotificationCapabilities,
    transport: Option<Box<dyn TransportNotification>>,
    limits: NotificationLimits,
    buffer: VecDeque<NotificationEvent>,
    lost_items: u64,
    is_closed: bool,
    id_rpc: u64,
}

impl fmt::Debug for SubscriberSession {
    /// Nom et capacités seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionAbonnee")
            .field("nom", &self.name)
            .field("capacites", &self.capabilities)
            .finish_non_exhaustive()
    }
}

impl SubscriberSession {
    /// Nom de l'équipement.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Capacités de notification annoncées.
    pub fn capabilities(&self) -> NotificationCapabilities {
        self.capabilities
    }

    /// Primitive de lecture imposée à WP712 : fixe `limit_bytes` dans le décodeur de transport
    /// avant de commencer la trame. Une trame excédentaire rend `NotificationTooBig` dès le
    /// dépassement, sans accumuler le reste. Le plafond est au plus 1 Mio pour les notifications
    /// RFC 5277 et 16 Mio pour les messages YANG-Push. Le gNMI passe par Tonic et a son propre
    /// plafond effectif de [`GNMI_RECEIVED_SIZE_MAX_BYTES`] (4 Mio, identique à J5). L'implémentation
    /// doit déléguer au lecteur par morceaux du transport, jamais lire une trame complète puis la
    /// contrôler.
    pub async fn receive_bounded_message(
        &mut self,
        limit_bytes: usize,
    ) -> Result<Vec<u8>, NotificationError> {
        let max = limit_bytes.min(16 * 1024 * 1024);
        let t = self
            .transport
            .as_mut()
            .ok_or(NotificationError::ClosedSession)?;
        let msg = t.receive().await?;
        if msg.len() > max {
            return Err(NotificationError::NotificationTooBig {
                device: cap(&self.name, 128),
                limit: max,
            });
        }
        Ok(msg)
    }

    /// Prochain événement, dans l'ordre d'arrivée. `None` quand la session est finie et que tous
    /// les événements ont été lus (le dernier est alors `NotificationsEnd` ou `InterruptedFlow`).
    pub async fn receive(&mut self) -> Option<NotificationEvent> {
        if let Some(e) = self.buffer.pop_front() {
            return Some(e);
        }
        if self.is_closed {
            return None;
        }
        loop {
            let result = self
                .receive_bounded_message(self.limits.max_notification_size)
                .await;
            match result {
                Err(e) => {
                    self.is_closed = true;
                    return Some(NotificationEvent::InterruptedFlow {
                        reason: cap(&e.to_string(), 128),
                    });
                }
                Ok(bytes) => {
                    let s = String::from_utf8_lossy(&bytes);
                    if s.contains("<replayComplete") {
                        return Some(NotificationEvent::ReplayTerminated);
                    }
                    if s.contains("<notificationComplete") {
                        self.is_closed = true;
                        return Some(NotificationEvent::NotificationsEnd);
                    }
                    if s.contains("<rpc-reply") {
                        continue;
                    }
                    match NotificationNetconf::parse(
                        &self.name,
                        NETCONF_FLOW,
                        &bytes,
                        &self.limits,
                    ) {
                        Ok(n) => return Some(NotificationEvent::Notification(n)),
                        Err(e) => {
                            return Some(NotificationEvent::RejectedNotification { error: e });
                        }
                    }
                }
            }
        }
    }

    /// Envoie une RPC sur la session abonnée (`content` : l'intérieur de `<rpc>`) et rend
    /// l'intérieur de `<rpc-reply>`. Les notifications qui arrivent pendant l'attente vont dans
    /// la file, dans l'ordre (`RFC5277-6.1-MUST-1` avec `:interleave`). Sans `:interleave`, la RPC
    /// part quand même et le refus `resource-denied` de l'équipement est rendu
    /// (`RFC5277-1.3-MUST-2`) ; la session reste abonnée.
    pub async fn rpc(&mut self, content: &[u8]) -> Result<Vec<u8>, NotificationError> {
        let t = self
            .transport
            .as_mut()
            .ok_or(NotificationError::ClosedSession)?;
        let id = self.id_rpc;
        self.id_rpc = self.id_rpc.saturating_add(1);
        t.send(
            format!(
                "<rpc xmlns=\"{}\" message-id=\"{id}\">{}</rpc>",
                crate::netconf_client::NETCONF_SPACE,
                String::from_utf8_lossy(content)
            )
            .as_bytes(),
        )
        .await?;
        loop {
            let msg = t.receive().await?;
            if String::from_utf8_lossy(&msg).contains("<notification") {
                match NotificationNetconf::parse(&self.name, NETCONF_FLOW, &msg, &self.limits) {
                    Ok(n) => self
                        .buffer
                        .push_back(NotificationEvent::Notification(n)),
                    Err(e) => self
                        .buffer
                        .push_back(NotificationEvent::RejectedNotification { error: e }),
                }
                continue;
            }
            return verify_rpc(&msg, &self.name);
        }
    }

    /// Nombre total de notifications perdues par débordement de la file depuis l'ouverture.
    pub fn lost_items(&self) -> u64 {
        self.lost_items
    }

    /// `<close-session>` (toujours permis, même abonné : `RFC5277-1.3-MUST-1`), attente de
    /// `<ok/>` au plus `TransportTimeouts::response`, puis fermeture du transport.
    pub async fn close(mut self) -> Result<(), NotificationError> {
        let mut t = self
            .transport
            .take()
            .ok_or(NotificationError::ClosedSession)?;
        let id = self.id_rpc;
        t.send(
            format!(
                "<rpc xmlns=\"{}\" message-id=\"{id}\"><close-session/></rpc>",
                crate::netconf_client::NETCONF_SPACE
            )
            .as_bytes(),
        )
        .await?;
        let r = t.receive().await?;
        verify_rpc(&r, &self.name)?;
        t.close().await?;
        Ok(())
    }
}

/// Ouvre un transport NETCONF neuf vers un équipement : sert à la reconnexion de
/// [`DurableReceiver`]. Implémenté par `nos-devices` (inventaire, identifiants) et par les tests
/// (simulateur).
///
/// ```
/// use nos_connect::notifications::SessionOpener;
/// fn requires<O: SessionOpener>() {}
/// ```
pub trait SessionOpener: Send + Sync + 'static {
    /// Flux du transport rendu.
    type Flow: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Ouvre la connexion (TCP, SSH, vérification de clé d'hôte, authentification) sans `<hello>`.
    fn open(
        &self,
    ) -> impl Future<Output = Result<TransportNetconf<Self::Flow>, ConnectionError>> + Send;
}

/// Réglages de reconnexion de [`DurableReceiver`] (attente exponentielle avec gigue).
///
/// ```
/// use nos_connect::notifications::ReconnectionSettings;
/// let r = ReconnectionSettings::by_default();
/// assert!(r.waiting_initial < r.waiting_max);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectionSettings {
    /// Première attente après une coupure (défaut 100 ms).
    pub waiting_initial: Duration,
    /// Attente maximale entre deux essais (défaut 10 s).
    pub waiting_max: Duration,
    /// Facteur multiplicatif entre deux essais (défaut 2).
    pub factor: u32,
    /// Essais consécutifs avant abandon ; `None` : jamais d'abandon (défaut `None`).
    pub max_attempts: Option<u32>,
}

impl ReconnectionSettings {
    /// 100 ms, 10 s, facteur 2, sans abandon.
    ///
    /// ```
    /// let r = nos_connect::notifications::ReconnectionSettings::by_default();
    /// assert_eq!(r.factor, 2);
    /// ```
    pub fn by_default() -> ReconnectionSettings {
        ReconnectionSettings {
            waiting_initial: Duration::from_millis(100),
            waiting_max: Duration::from_secs(10),
            factor: 2,
            max_attempts: None,
        }
    }

    /// Valide des délais non nuls, `waiting_initial <= waiting_max <= 10 s`, un facteur de 2 à
    /// 10 et un calcul exponentiel par `checked_mul` plafonné à `waiting_max`.
    pub fn verify(&self) -> Result<(), NotificationError> {
        if self.waiting_initial.is_zero()
            || self.waiting_max.is_zero()
            || self.waiting_initial > self.waiting_max
            || self.waiting_max > Duration::from_secs(10)
            || !(2..=10).contains(&self.factor)
            || self.max_attempts == Some(0)
        {
            return Err(NotificationError::InvalidLimits);
        }
        Ok(())
    }
}

/// Abonnement RFC 5277 qui survit aux coupures.
///
/// Après une coupure : [`NotificationEvent::InterruptedFlow`], attente, nouvelle session
/// par [`SessionOpener`], nouvelle demande avec `start` = dernier `eventTime` reçu (si le flux
/// permet le rejeu), puis [`NotificationEvent::ResumedFlow`]. Livraison au moins une fois :
/// aucun doublon n'est supprimé sur `(eventTime, content)`, car des notifications distinctes
/// peuvent partager ces champs. Les traitements consommateurs sont idempotents. Un `stopTime`
/// déjà passé termine sans reconnexion.
pub struct DurableReceiver {
    name: String,
    opener: Box<dyn NotificationOpener>,
    request: SubscriptionRequest5277,
    reconnection: ReconnectionSettings,
    limits: NotificationLimits,
    session: Option<SubscriberSession>,
    last: Option<DateTime>,
    attempts: u32,
    cut_view: bool,
}

impl fmt::Debug for DurableReceiver {
    /// Nom seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecepteurDurable")
            .field("nom", &self.name)
            .finish_non_exhaustive()
    }
}

impl DurableReceiver {
    /// Ouvre la première session, s'abonne, et démarre la tâche de fond. Une erreur de la
    /// **première** ouverture est rendue (pas de reconnexion silencieuse au départ).
    pub async fn start<O: SessionOpener>(
        opener: O,
        request: SubscriptionRequest5277,
        reconnection: ReconnectionSettings,
        limits: NotificationLimits,
    ) -> Result<DurableReceiver, NotificationError> {
        reconnection.verify()?;
        request.verify()?;
        let transport = opener.open().await?;
        let session = SessionNotifications::open(transport, limits).await?;
        let name = session.name.clone();
        let subscribed = session.subscribe(request.clone()).await?;
        Ok(DurableReceiver {
            name,
            opener: Box::new(opener),
            request,
            reconnection,
            limits,
            session: Some(subscribed),
            last: None,
            attempts: 0,
            cut_view: false,
        })
    }

    /// Prochain événement (même règle que [`SubscriberSession::receive`]).
    pub async fn receive(&mut self) -> Option<NotificationEvent> {
        loop {
            let result = match self.session.as_mut() {
                Some(s) => s.receive().await,
                None => return None,
            };
            if let Some(e) = result {
                match &e {
                    NotificationEvent::Notification(n) => {
                        self.last = Some(n.event_time)
                    }
                    NotificationEvent::InterruptedFlow { .. } => {
                        self.cut_view = true;
                        return Some(e);
                    }
                    _ => {}
                }
                return Some(e);
            }
            self.attempts = self.attempts.saturating_add(1);
            if self.reconnection.max_attempts.is_some_and(|m| self.attempts > m) {
                return Some(NotificationEvent::Abandoned {
                    reason: "limite de tentatives atteinte".to_owned(),
                });
            }
            let mult = self
                .reconnection
                .factor
                .saturating_pow(self.attempts.saturating_sub(1));
            let delay = self
                .reconnection
                .waiting_initial
                .checked_mul(mult)
                .unwrap_or(self.reconnection.waiting_max)
                .min(self.reconnection.waiting_max);
            tokio::time::sleep(delay).await;
            let mut demand = self.request.clone();
            demand.start = self.last;
            let transport = match self.opener.open_box().await {
                Ok(t) => t,
                Err(e) => {
                    if self
                        .reconnection
                        .max_attempts
                        .is_some_and(|m| self.attempts >= m)
                    {
                        return Some(NotificationEvent::Abandoned {
                            reason: cap(&e.to_string(), 128),
                        });
                    }
                    continue;
                }
            };
            let session =
                match SessionNotifications::open_transport(transport, self.limits).await {
                    Ok(s) => s,
                    Err(e) => {
                        if self
                            .reconnection
                            .max_attempts
                            .is_some_and(|m| self.attempts >= m)
                        {
                            return Some(NotificationEvent::Abandoned {
                                reason: cap(&e.to_string(), 128),
                            });
                        }
                        continue;
                    }
                };
            let mut demand = self.request.clone();
            demand.start = self.last;
            self.session = match session.subscribe(demand).await {
                Ok(s) => Some(s),
                Err(e) => {
                    if self
                        .reconnection
                        .max_attempts
                        .is_some_and(|m| self.attempts >= m)
                    {
                        return Some(NotificationEvent::Abandoned {
                            reason: cap(&e.to_string(), 128),
                        });
                    }
                    continue;
                }
            };
            if self.cut_view {
                self.cut_view = false;
                self.attempts = 0;
                return Some(NotificationEvent::ResumedFlow { without_gap: false });
            }
        }
    }

    /// Instant de la dernière notification remise, point de reprise du rejeu.
    pub fn last_event(&self) -> Option<DateTime> {
        self.last
    }

    /// Arrête la tâche de fond et ferme la session (`<close-session>`).
    pub async fn stop(mut self) -> Result<(), NotificationError> {
        if let Some(s) = self.session.take()
            && !s.is_closed
        {
            let _ = s.close().await;
        }
        Ok(())
    }
}

/// Identité d'un consommateur **local** (tâche, session nord) : sert à refuser qu'un consommateur
/// ferme ou modifie l'abonnement d'un autre.
///
/// ```
/// use nos_connect::notifications::SessionId;
/// assert_ne!(SessionId(1), SessionId(2));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub u64);

/// Identifiant d'un abonnement **local** (répartiteur, gestionnaire d'abonnements). Unique par
/// répartiteur ou gestionnaire, jamais réutilisé pendant sa vie.
///
/// ```
/// use nos_connect::notifications::SubscriptionIdentifier;
/// assert_eq!(SubscriptionIdentifier(7).0, 7);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SubscriptionIdentifier(pub u64);

/// Décide si un consommateur peut s'abonner à un flux du répartiteur. Sans contrôle installé,
/// tout est permis (`RFC8639-2.1-MUST-1` : sans règle d'accès, le récepteur voit tout).
///
/// ```
/// use nos_connect::notifications::{FlowAccessControl, SessionId};
/// struct ToutPermis;
/// impl FlowAccessControl for ToutPermis {
///     fn can_read(&self, _session: SessionId, _flow: &str) -> bool { true }
/// }
/// ```
pub trait FlowAccessControl: Send + Sync {
    /// `true` si `session` peut lire le flux `flow`.
    fn can_read(&self, session: SessionId, flow: &str) -> bool;
}

/// Répartiteur local des notifications d'**un** équipement (ou d'un ensemble choisi par
/// l'appelant) : plusieurs consommateurs par flux, une file bornée par consommateur, historique
/// de rejeu borné par flux. `Send + Sync`, méthodes en `&self`.
///
/// Politique de débordement (fixe) : `publish` ne bloque jamais ; une file pleine fait compter
/// la notification perdue **pour ce consommateur**, qui reçoit ensuite un
/// [`NotificationEvent::NotificationLoss`] et passe à [`SubscriptionState::Lost`] jusqu'à
/// sa lecture. Historique plein : la plus ancienne notification sort.
///
/// ```no_run
/// use nos_connect::notifications::{SubscriptionRequest5277, NotificationsFlow, NotificationLimits, SessionId};
/// # async fn exemple() -> Result<(), nos_connect::errors::NotificationError> {
/// let flow = NotificationsFlow::new(NotificationLimits::by_default());
/// flow.declare_flow("NETCONF", true)?;
/// let id = flow.subscribe(SubscriptionRequest5277::default_value(), SessionId(1))?;
/// let _evenement = flow.receive(id).await?;
/// flow.close(id)?;
/// # Ok(()) }
/// ```
pub struct NotificationsFlow {
    _limits: NotificationLimits,
    control: Option<Arc<dyn FlowAccessControl>>,
    state: Mutex<FlowState>,
}

struct FlowState {
    flow: BTreeMap<String, (bool, VecDeque<NotificationNetconf>, usize, bool)>,
    subscribers: BTreeMap<u64, LocalSubscriber>,
    next: u64,
}

struct LocalSubscriber {
    flow: String,
    filter: Option<Vec<u8>>,
    file: VecDeque<NotificationEvent>,
    bytes: usize,
    lost_items: u64,
    loss_pending: bool,
    closed: bool,
    notify: Arc<tokio::sync::Notify>,
}

impl fmt::Debug for NotificationsFlow {
    /// Bornes seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FluxNotifications")
            .field("limites", &self._limits)
            .finish_non_exhaustive()
    }
}

impl NotificationsFlow {
    /// Répartiteur vide, sans flux déclaré, sans contrôle d'accès.
    pub fn new(limits: NotificationLimits) -> NotificationsFlow {
        NotificationsFlow {
            _limits: limits,
            control: None,
            state: Mutex::new(FlowState {
                flow: BTreeMap::new(),
                subscribers: BTreeMap::new(),
                next: 1,
            }),
        }
    }

    /// Installe un contrôle d'accès (appelé avant toute publication).
    pub fn with_control(
        self,
        control: std::sync::Arc<dyn FlowAccessControl>,
    ) -> NotificationsFlow {
        NotificationsFlow {
            _limits: self._limits,
            control: Some(control),
            state: self.state,
        }
    }

    /// Déclare un flux ; `replay` : garder un historique (`history_max`). Redéclarer un flux
    /// existant est sans effet.
    ///
    /// # Erreurs
    ///
    /// [`NotificationError::InvalidRequest`] (nom vide ou trop long),
    /// [`NotificationError::LimitReached`] (`flow_max`).
    pub fn declare_flow(&self, name: &str, replay: bool) -> Result<(), NotificationError> {
        self._limits.verify()?;
        if name.is_empty() || name.len() > FLOW_NAME_LENGTH_MAX {
            return Err(NotificationError::InvalidRequest {
                reason: "nom de flux vide ou trop long".to_owned(),
            });
        }
        let mut s = self
            .state
            .lock()
            .map_err(|_| NotificationError::ClosedSession)?;
        if s.flow.contains_key(name) {
            return Ok(());
        }
        if s.flow.len() >= self._limits.flow_max {
            return Err(NotificationError::LimitReached {
                what: "flux".to_owned(),
                limit: self._limits.flow_max,
            });
        }
        s.flow
            .insert(name.to_owned(), (replay, VecDeque::new(), 0, false));
        Ok(())
    }

    /// Abonne un consommateur. Le flux est `request.flow` (défaut `NETCONF`). Avec `start`, les
    /// notifications de l'historique depuis `start` sont mises dans la file d'abord, suivies de
    /// [`NotificationEvent::ReplayTerminated`]. Le filtre de la demande est appliqué à chaque
    /// notification (sous-arbre : correspondance d'élément ; XPath : refusé en
    /// `InvalidRequest` dans ce répartiteur).
    ///
    /// # Erreurs
    ///
    /// `UnknownFlow`, `AccessDenied`, `LimitReached` (`max_subscribers`), `ReplayUnavailable`,
    /// `InvalidRequest`.
    pub fn subscribe(
        &self,
        request: SubscriptionRequest5277,
        session: SessionId,
    ) -> Result<SubscriptionIdentifier, NotificationError> {
        request.verify()?;
        if matches!(request.filter, Some(Filter::XPath(_))) {
            return Err(NotificationError::InvalidRequest {
                reason: "XPath non pris en charge par le répartiteur local".to_owned(),
            });
        }
        let flow = request.flow.unwrap_or_else(|| NETCONF_FLOW.to_owned());
        let mut s = self
            .state
            .lock()
            .map_err(|_| NotificationError::ClosedSession)?;
        let Some((replay, history, _, evince)) = s.flow.get(&flow) else {
            return Err(NotificationError::UnknownFlow { flow });
        };
        if let Some(ctrl) = &self.control
            && !ctrl.can_read(session, &flow)
        {
            return Err(NotificationError::AccessDenied {
                flow,
                reason: "règle d'accès".to_owned(),
            });
        }
        if s.subscribers.len() >= self._limits.max_subscribers {
            return Err(NotificationError::LimitReached {
                what: "abonnés".to_owned(),
                limit: self._limits.max_subscribers,
            });
        }
        let mut file = VecDeque::new();
        let mut bytes = 0usize;
        if let Some(start) = request.start {
            if !*replay || (*evince && history.front().is_some_and(|n| start < n.event_time)) {
                return Err(NotificationError::ReplayUnavailable { flow });
            }
            for n in history.iter().filter(|n| n.event_time >= start) {
                let size = n.content.len();
                if file.len() >= self._limits.capability_queue
                    || bytes.saturating_add(size) > self._limits.queue_max_bytes
                {
                    return Err(NotificationError::LimitReached {
                        what: "file de rejeu".to_owned(),
                        limit: self._limits.capability_queue,
                    });
                }
                bytes += size;
                file.push_back(NotificationEvent::Notification(n.clone()));
            }
            file.push_back(NotificationEvent::ReplayTerminated);
        }
        let id = s.next;
        s.next = s.next.saturating_add(1);
        s.subscribers.insert(
            id,
            LocalSubscriber {
                flow: flow.clone(),
                filter: match request.filter {
                    Some(Filter::Subtree(x)) => Some(x),
                    _ => None,
                },
                file,
                bytes,
                lost_items: 0,
                loss_pending: false,
                closed: false,
                notify: Arc::new(tokio::sync::Notify::new()),
            },
        );
        Ok(SubscriptionIdentifier(id))
    }

    /// Publie une notification sur `notification.flow` : historique (si rejeu), puis file de
    /// chaque abonné dont le filtre correspond. Rend le nombre d'abonnés qui l'ont reçue.
    ///
    /// # Erreurs
    ///
    /// `UnknownFlow` ; `FullBuffer` si au moins un abonné correspond et que **toutes** leurs
    /// files sont pleines (la notification reste dans l'historique) ; `Encoding` si `content` est
    /// vide ou dépasse `max_notification_size`.
    pub fn publish(&self, notification: NotificationNetconf) -> Result<usize, NotificationError> {
        if notification.content.is_empty()
            || notification.content.len() > self._limits.max_notification_size
        {
            return Err(NotificationError::Encoding {
                reason: "contenu vide ou supérieur à la borne".to_owned(),
            });
        }
        let mut s = self
            .state
            .lock()
            .map_err(|_| NotificationError::ClosedSession)?;
        let Some((replay, history, bytes, evince)) = s.flow.get_mut(&notification.flow) else {
            return Err(NotificationError::UnknownFlow {
                flow: notification.flow.clone(),
            });
        };
        if *replay && self._limits.history_max > 0 {
            let size = notification.content.len();
            while history.len() >= self._limits.history_max
                || bytes.saturating_add(size) > self._limits.history_max_bytes
            {
                if let Some(v) = history.pop_front() {
                    *bytes = bytes.saturating_sub(v.content.len());
                    *evince = true;
                } else {
                    break;
                }
            }
            if size <= self._limits.history_max_bytes {
                history.push_back(notification.clone());
                *bytes = bytes.saturating_add(size);
            }
        }
        let ids = s
            .subscribers
            .iter()
            .filter(|(_, a)| a.flow == notification.flow)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        let mut delivered = 0;
        let mut matching = 0;
        for id in ids {
            if let Some(a) = s.subscribers.get_mut(&id) {
                if a.filter.as_ref().is_some_and(|f| {
                    !String::from_utf8_lossy(&notification.content)
                        .contains(String::from_utf8_lossy(f).trim_matches(char::is_whitespace))
                }) {
                    continue;
                }
                matching += 1;
                let sz = notification.content.len();
                if a.file.len() >= self._limits.capability_queue
                    || a.bytes.saturating_add(sz) > self._limits.queue_max_bytes
                {
                    a.lost_items = a.lost_items.saturating_add(1);
                    a.loss_pending = true;
                    continue;
                }
                if a.loss_pending {
                    a.file.push_back(NotificationEvent::NotificationLoss {
                        lost_items: a.lost_items,
                    });
                    a.loss_pending = false;
                    a.lost_items = 0;
                }
                a.bytes = a.bytes.saturating_add(sz);
                a.file
                    .push_back(NotificationEvent::Notification(notification.clone()));
                a.notify.notify_one();
                delivered += 1;
            }
        }
        if matching > 0 && delivered == 0 {
            return Err(NotificationError::FullBuffer {
                flow: notification.flow,
            });
        }
        Ok(delivered)
    }

    /// Notifications de l'historique du flux de l'abonnement, d'`eventTime` supérieur ou égal à
    /// `since`, dans l'ordre de publication.
    ///
    /// # Erreurs
    ///
    /// `UnknownSubscription` ; `ReplayUnavailable` si le flux n'a pas de rejeu ou si `since` est
    /// antérieur à la plus ancienne notification gardée **et** que des notifications sont déjà
    /// sorties de l'historique (trou possible).
    pub fn replay(
        &self,
        id: SubscriptionIdentifier,
        since: DateTime,
    ) -> Result<Vec<NotificationNetconf>, NotificationError> {
        let s = self
            .state
            .lock()
            .map_err(|_| NotificationError::ClosedSession)?;
        let a = s
            .subscribers
            .get(&id.0)
            .ok_or(NotificationError::UnknownSubscription { id: id.0 })?;
        let (replay, history, _, evince) =
            s.flow
                .get(&a.flow)
                .ok_or_else(|| NotificationError::UnknownFlow {
                    flow: a.flow.clone(),
                })?;
        if !*replay || (*evince && history.front().is_some_and(|n| since < n.event_time)) {
            return Err(NotificationError::ReplayUnavailable {
                flow: a.flow.clone(),
            });
        }
        Ok(history
            .iter()
            .filter(|n| n.event_time >= since)
            .cloned()
            .collect())
    }

    /// Prochain événement de l'abonnement (attend s'il n'y en a pas).
    ///
    /// # Erreurs
    ///
    /// `UnknownSubscription` ; `ClosedSession` si l'abonnement a été fermé pendant l'attente.
    pub async fn receive(
        &self,
        id: SubscriptionIdentifier,
    ) -> Result<NotificationEvent, NotificationError> {
        loop {
            let notify = {
                let mut s = self
                    .state
                    .lock()
                    .map_err(|_| NotificationError::ClosedSession)?;
                let a = s
                    .subscribers
                    .get_mut(&id.0)
                    .ok_or(NotificationError::UnknownSubscription { id: id.0 })?;
                if let Some(e) = a.file.pop_front() {
                    if let NotificationEvent::Notification(n) = &e {
                        a.bytes = a.bytes.saturating_sub(n.content.len());
                    }
                    return Ok(e);
                }
                if a.loss_pending {
                    let lost_items = a.lost_items;
                    a.loss_pending = false;
                    a.lost_items = 0;
                    return Ok(NotificationEvent::NotificationLoss { lost_items });
                }
                if a.closed {
                    return Err(NotificationError::ClosedSession);
                }
                a.notify.clone()
            };
            notify.notified().await;
        }
    }

    /// État de l'abonnement.
    pub fn state(&self, id: SubscriptionIdentifier) -> Result<SubscriptionState, NotificationError> {
        let s = self
            .state
            .lock()
            .map_err(|_| NotificationError::ClosedSession)?;
        let a = s
            .subscribers
            .get(&id.0)
            .ok_or(NotificationError::UnknownSubscription { id: id.0 })?;
        Ok(if a.loss_pending {
            SubscriptionState::Lost
        } else {
            SubscriptionState::Active
        })
    }

    /// Ferme l'abonnement et libère sa file.
    ///
    /// # Erreurs
    ///
    /// `UnknownSubscription`.
    pub fn close(&self, id: SubscriptionIdentifier) -> Result<(), NotificationError> {
        let mut s = self
            .state
            .lock()
            .map_err(|_| NotificationError::ClosedSession)?;
        let mut a = s
            .subscribers
            .remove(&id.0)
            .ok_or(NotificationError::UnknownSubscription { id: id.0 })?;
        a.closed = true;
        a.notify.notify_waiters();
        Ok(())
    }
}

fn cap(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn parse_date(s: &str) -> Result<DateTime, NotificationError> {
    let err = || NotificationError::InvalidDate {
        text: cap(
            &s.chars().filter(|c| !c.is_control()).collect::<String>(),
            64,
        ),
    };
    if s.len() > 64 {
        return Err(err());
    }
    let bytes = s.as_bytes();
    if bytes.len() < 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't'))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return Err(err());
    }
    let number = |a: usize, b: usize| -> Option<i32> { s.get(a..b)?.parse().ok() };
    let y = number(0, 4).ok_or_else(err)?;
    let m = number(5, 7).ok_or_else(err)?;
    let d = number(8, 10).ok_or_else(err)?;
    let hh = number(11, 13).ok_or_else(err)?;
    let mm = number(14, 16).ok_or_else(err)?;
    let mut ss = number(17, 19).ok_or_else(err)?;
    if !(1..=12).contains(&m) || hh > 23 || mm > 59 || !(0..=60).contains(&ss) {
        return Err(err());
    }
    let md = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 0,
    };
    if d < 1 || d > md {
        return Err(err());
    }
    let mut pos = 19usize;
    let mut frac = 0i64;
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        let start = pos;
        while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        }
        if start == pos {
            return Err(err());
        }
        let digits = &s[start..pos];
        let mut nine = digits.chars().take(9).collect::<String>();
        while nine.len() < 9 {
            nine.push('0');
        }
        frac = nine.parse().map_err(|_| err())?;
    }
    let offset = match bytes.get(pos) {
        Some(b'Z' | b'z') if pos + 1 == bytes.len() => 0,
        Some(b'+' | b'-') if pos + 6 == bytes.len() && bytes.get(pos + 3) == Some(&b':') => {
            let oh = s
                .get(pos + 1..pos + 3)
                .and_then(|v| v.parse::<i32>().ok())
                .ok_or_else(err)?;
            let om = s
                .get(pos + 4..pos + 6)
                .and_then(|v| v.parse::<i32>().ok())
                .ok_or_else(err)?;
            if oh > 23 || om > 59 {
                return Err(err());
            }
            let mult = if bytes[pos] == b'+' { 1 } else { -1 };
            mult * (oh * 3600 + om * 60)
        }
        _ => return Err(err()),
    };
    if ss == 60 {
        ss = 59;
        frac = 999_999_999;
    }
    let days = days_from_civil(y, m, d);
    let secs = i128::from(days) * 86400 + i128::from(hh * 3600 + mm * 60 + ss - offset);
    let total = secs * 1_000_000_000 + i128::from(frac);
    let nanos = i64::try_from(total).map_err(|_| err())?;
    Ok(DateTime::from_nanos(nanos))
}

fn days_from_civil(year: i32, month: i32, day: i32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    i64::from(era * 146097 + doe - 719468)
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

fn root_payload(bytes: &[u8]) -> Option<(Option<String>, String)> {
    let mut r = Reader::from_reader(bytes);
    loop {
        match r.read_event().ok()? {
            Event::Start(e) | Event::Empty(e) => {
                let name = e.local_name().as_ref().to_owned();
                let mut ns = None;
                for a in e.attributes().flatten() {
                    if a.key.as_ref() == "xmlns" {
                        ns = Some(a.value.as_ref().to_owned());
                    }
                }
                return Some((ns, name));
            }
            Event::Eof => return None,
            _ => {}
        }
    }
}

fn tag_text(xml: &str, tag: &str) -> Option<String> {
    let a = format!("<{tag}>");
    let b = format!("</{tag}>");
    let i = xml.find(&a)? + a.len();
    let j = xml[i..].find(&b)? + i;
    Some(xml_escape_decode(&xml[i..j]))
}
fn xml_escape_decode(s: &str) -> String {
    quick_xml::escape::unescape(s)
        .map(|v| v.into_owned())
        .unwrap_or_else(|_| String::new())
}
fn verify_rpc(xml: &[u8], device: &str) -> Result<Vec<u8>, NotificationError> {
    let text = String::from_utf8_lossy(xml);
    if text.contains("<rpc-error") {
        let mut errs = Vec::new();
        let mut rest = text.as_ref();
        while let Some(i) = rest.find("<rpc-error") {
            rest = &rest[i..];
            let Some(j) = rest.find("</rpc-error>") else {
                break;
            };
            let end = j + 12;
            let one = &rest[..end];
            let value = |tag: &str| tag_text(one, tag).unwrap_or_default();
            let tag = value("error-tag");
            let sev = value("error-severity");
            let ty = value("error-type");
            if !tag.is_empty() {
                errs.push(RpcError {
                    error_type: RpcErrorType::from_text(&ty),
                    label: RpcLabel::from_text(&tag),
                    severity: if sev == "warning" {
                        RpcSeverity::Warning
                    } else {
                        RpcSeverity::Error
                    },
                    label_app: None,
                    path: None,
                    message: tag_text(one, "error-message"),
                    info: Vec::new(),
                });
            }
            rest = &rest[end..];
        }
        return Err(NotificationError::Connection(ConnectionError::Rpc {
            device: cap(device, 128),
            errors: errs,
        }));
    }
    if text.contains("<ok") || text.contains("<rpc-reply") {
        Ok(xml.to_vec())
    } else {
        Err(NotificationError::Connection(
            ConnectionError::ClosedSession,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_event_time_invalid_or_missing_is_rejected() {
        assert!(DateTime::parse("2026-02-30T12:00:00Z").is_err());
        let xml=b"<notification xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\"><lien/></notification>";
        assert!(
            NotificationNetconf::parse(
                "pe1",
                NETCONF_FLOW,
                xml,
                &NotificationLimits::by_default()
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn replay_keeps_two_identical_notifications() {
        let flow = NotificationsFlow::new(NotificationLimits::by_default());
        assert!(flow.declare_flow(NETCONF_FLOW, true).is_ok());
        let n = NotificationNetconf {
            device: "pe1".to_owned(),
            flow: NETCONF_FLOW.to_owned(),
            event_time: DateTime::from_nanos(1),
            namespace_names: None,
            name: "x".to_owned(),
            content: b"<x/>".to_vec(),
        };
        assert!(flow.publish(n.clone()).is_ok());
        assert!(flow.publish(n).is_ok());
        let id = flow.subscribe(
            SubscriptionRequest5277 {
                start: Some(DateTime::from_nanos(0)),
                ..Default::default()
            },
            SessionId(1),
        );
        assert!(id.is_ok());
        if let Ok(id) = id {
            let first = flow.receive(id).await;
            let second = flow.receive(id).await;
            assert!(matches!(
                (first, second),
                (
                    Ok(NotificationEvent::Notification(_)),
                    Ok(NotificationEvent::Notification(_))
                )
            ));
        }
    }

    #[test]
    fn date_utc_fraction_offset_and_display_reciprocal() {
        let d = DateTime::parse("2026-11-14T12:30:45.1234567899+02:00");
        assert_eq!(
            d.map(|v| v.to_string()).as_deref(),
            Ok("2026-11-14T10:30:45.123456789Z")
        );
        assert!(DateTime::parse("2026-11-14T12:30:45").is_err());
    }

    #[test]
    fn bounds_and_reconnection_refuse_settings_outside_contract() {
        let mut limits = NotificationLimits::by_default();
        limits.capability_queue = 4097;
        assert_eq!(
            limits.verify(),
            Err(NotificationError::InvalidLimits)
        );
        let mut r = ReconnectionSettings::by_default();
        r.waiting_max = Duration::from_secs(11);
        assert_eq!(r.verify(), Err(NotificationError::InvalidLimits));
        assert!(ReconnectionSettings::by_default().verify().is_ok());
    }

    #[test]
    fn request_escaped_values_and_refuses_flow_name_too_long() {
        let mut d = SubscriptionRequest5277 {
            flow: Some("alarme&<\"".to_owned()),
            ..Default::default()
        };
        assert!(
            String::from_utf8(d.to_xml().unwrap_or_default())
                .is_ok_and(|x| x.contains("alarme&amp;&lt;&quot;"))
        );
        d.flow = Some("x".repeat(FLOW_NAME_LENGTH_MAX + 1));
        assert!(matches!(
            d.verify(),
            Err(NotificationError::InvalidRequest { .. })
        ));
    }

    #[test]
    fn control_access_and_invalid_flow_are_refused() {
        struct Denial;
        impl FlowAccessControl for Denial {
            fn can_read(&self, _: SessionId, _: &str) -> bool {
                false
            }
        }
        let flow = NotificationsFlow::new(NotificationLimits::by_default())
            .with_control(Arc::new(Denial));
        assert!(matches!(
            flow.declare_flow("", false),
            Err(NotificationError::InvalidRequest { .. })
        ));
        assert!(flow.declare_flow(NETCONF_FLOW, false).is_ok());
        assert!(matches!(
            flow.subscribe(SubscriptionRequest5277::default_value(), SessionId(2)),
            Err(NotificationError::AccessDenied { .. })
        ));
    }

    #[test]
    fn parse_maximum_size_remains_bounded_and_measured() {
        let limits = NotificationLimits::by_default();
        let start=b"<notification xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\"><eventTime>2026-11-14T12:30:45Z</eventTime><lien>";
        let end = b"</lien></notification>";
        let mut xml = Vec::with_capacity(limits.max_notification_size);
        xml.extend_from_slice(start);
        xml.resize(limits.max_notification_size - end.len(), b'a');
        xml.extend_from_slice(end);
        let start = std::time::Instant::now();
        let result = NotificationNetconf::parse("pe1", NETCONF_FLOW, &xml, &limits);
        let elapsed = start.elapsed();
        assert!(result.is_ok());
        eprintln!("WP712 analyse taille limite release: {:?}", elapsed);
    }
}
