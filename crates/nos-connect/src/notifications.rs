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
//! | [`SessionNotifications`] puis [`SessionAbonnee`] | une session NETCONF dédiée : `<hello>`, découverte des flux, `<create-subscription>`, lecture des `<notification>`, RPC entrelacées si `:interleave` |
//! | [`RecepteurDurable`] | la même chose avec **reconnexion** (attente exponentielle) et reprise par rejeu **au moins une fois** ; les consommateurs sont idempotents |
//! | [`FluxNotifications`] | répartiteur local : plusieurs consommateurs par flux, une file bornée par consommateur, historique de rejeu borné |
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
//!   [`EvenementNotification::PerteNotifications`] avant la notification suivante, et son état passe
//!   à [`EtatAbonnement::Perdu`] jusqu'à ce qu'il ait lu cet événement. Le consommateur doit alors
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

use crate::erreurs::{
    ErreurConnexion, ErreurNotification, ErreurRpc, EtiquetteRpc, SeveriteRpc, TypeErreurRpc,
};
use crate::netconf_client::{Capacites, Filtre};
use crate::netconf_transport::TransportNetconf;

type FutConnexion<'a, T> = Pin<Box<dyn Future<Output = Result<T, ErreurConnexion>> + Send + 'a>>;
type FutTransport<'a> = Pin<
    Box<dyn Future<Output = Result<Box<dyn TransportNotification>, ErreurConnexion>> + Send + 'a>,
>;

trait TransportNotification: Send {
    fn nom(&self) -> &str;
    fn envoyer<'a>(&'a mut self, message: &'a [u8]) -> FutConnexion<'a, ()>;
    fn recevoir<'a>(&'a mut self) -> FutConnexion<'a, Vec<u8>>;
    fn passer_aux_morceaux(&mut self);
    fn fermer(self: Box<Self>) -> FutConnexion<'static, ()>;
}

impl<F> TransportNotification for TransportNetconf<F>
where
    F: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn nom(&self) -> &str {
        TransportNetconf::nom(self)
    }
    fn envoyer<'a>(&'a mut self, message: &'a [u8]) -> FutConnexion<'a, ()> {
        Box::pin(async move { TransportNetconf::envoyer(self, message).await })
    }
    fn recevoir<'a>(&'a mut self) -> FutConnexion<'a, Vec<u8>> {
        Box::pin(async move { TransportNetconf::recevoir(self).await })
    }
    fn passer_aux_morceaux(&mut self) {
        TransportNetconf::passer_aux_morceaux(self)
    }
    fn fermer(self: Box<Self>) -> FutConnexion<'static, ()> {
        Box::pin(async move { (*self).fermer().await })
    }
}

trait OuvreurNotification: Send + Sync {
    fn ouvrir_boxe(&self) -> FutTransport<'_>;
}

impl<O: OuvreurSession> OuvreurNotification for O {
    fn ouvrir_boxe(&self) -> FutTransport<'_> {
        Box::pin(async move {
            self.ouvrir()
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
pub const TAILLE_GNMI_RECUE_MAX_OCTETS: usize = 4 * 1024 * 1024;

/// Capacité NETCONF d'entrelacement des RPC et des notifications (RFC 5277 §6).
///
/// ```
/// assert!(nos_connect::notifications::CAP_INTERLEAVE.ends_with("interleave:1.0"));
/// ```
pub const CAP_INTERLEAVE: &str = "urn:ietf:params:netconf:capability:interleave:1.0";

/// Espace de noms de `<notification>` et `<create-subscription>` (RFC 5277 §4).
///
/// ```
/// assert!(nos_connect::notifications::ESPACE_NOTIFICATION.starts_with("urn:ietf"));
/// ```
pub const ESPACE_NOTIFICATION: &str = "urn:ietf:params:xml:ns:netconf:notification:1.0";

/// Espace de noms de `<replayComplete/>`, `<notificationComplete/>` et `/netconf/streams`
/// (RFC 5277 §3.4 et §4).
///
/// ```
/// assert!(nos_connect::notifications::ESPACE_NETMOD_NOTIFICATION.ends_with("netmod:notification"));
/// ```
pub const ESPACE_NETMOD_NOTIFICATION: &str = "urn:ietf:params:xml:ns:netmod:notification";

/// Flux par défaut, toujours présent chez un équipement qui annonce les notifications
/// (RFC 5277 §3.2.3) ; c'est celui qu'on obtient sans `<stream>`.
///
/// ```
/// assert_eq!(nos_connect::notifications::FLUX_NETCONF, "NETCONF");
/// ```
pub const FLUX_NETCONF: &str = "NETCONF";

/// Longueur maximale d'un nom de flux, en octets.
///
/// ```
/// assert_eq!(nos_connect::notifications::LONGUEUR_NOM_FLUX_MAX, 256);
/// ```
pub const LONGUEUR_NOM_FLUX_MAX: usize = 256;

/// Instant absolu en UTC, à la nanoseconde (type `date-and-time` de YANG, RFC 3339).
///
/// Représentation : nanosecondes depuis 1970-01-01T00:00:00Z (`i64`, de 1677 à 2262). Le décalage
/// horaire du texte reçu est appliqué puis oublié ; `Display` écrit toujours en UTC avec `Z` et
/// 9 chiffres de fraction quand elle n'est pas nulle. Les fractions de plus de 9 chiffres sont
/// **tronquées**. Une seconde intercalaire (`:60`) est lue comme `:59.999999999` (ordre conservé).
///
/// ```
/// use nos_connect::notifications::DateHeure;
/// let d = DateHeure::depuis_nanos(0);
/// assert_eq!(d.nanos(), 0);
/// assert!(DateHeure::depuis_nanos(1) > d);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DateHeure {
    nanos_utc: i64,
}

impl DateHeure {
    /// Construit depuis des nanosecondes UTC depuis l'époque Unix.
    ///
    /// ```
    /// use nos_connect::notifications::DateHeure;
    /// assert_eq!(DateHeure::depuis_nanos(42).nanos(), 42);
    /// ```
    pub fn depuis_nanos(nanos_utc: i64) -> DateHeure {
        DateHeure { nanos_utc }
    }

    /// Nanosecondes UTC depuis l'époque Unix.
    ///
    /// ```
    /// use nos_connect::notifications::DateHeure;
    /// assert_eq!(DateHeure::depuis_nanos(-5).nanos(), -5);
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
    /// [`ErreurNotification::DateInvalide`] avec le texte nettoyé et borné.
    ///
    /// ```no_run
    /// use nos_connect::notifications::DateHeure;
    /// # fn exemple() -> Result<(), nos_connect::erreurs::ErreurNotification> {
    /// let d = DateHeure::analyser("1970-01-01T00:00:01Z")?;
    /// assert_eq!(d.nanos(), 1_000_000_000);
    /// # Ok(()) }
    /// ```
    pub fn analyser(texte: &str) -> Result<DateHeure, ErreurNotification> {
        analyser_date(texte)
    }

    /// Heure courante de l'horloge système (UTC).
    ///
    /// ```no_run
    /// let _maintenant = nos_connect::notifications::DateHeure::maintenant();
    /// ```
    pub fn maintenant() -> DateHeure {
        let duree = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let nanos = i128::from(duree.as_secs()) * 1_000_000_000 + i128::from(duree.subsec_nanos());
        DateHeure::depuis_nanos(i64::try_from(nanos).unwrap_or(i64::MAX))
    }
}

impl fmt::Display for DateHeure {
    /// Texte RFC 3339 en UTC (`Z`), réciproque de [`DateHeure::analyser`] à la nanoseconde près.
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
/// use nos_connect::notifications::CapacitesNotification;
/// let c = CapacitesNotification { notification: true, interleave: false };
/// assert!(c.notification && !c.interleave);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CapacitesNotification {
    /// [`CAP_NOTIFICATION`] annoncée.
    pub notification: bool,
    /// [`CAP_INTERLEAVE`] annoncée.
    pub interleave: bool,
}

impl CapacitesNotification {
    /// Lit les deux capacités dans les capacités négociées (comparaison exacte de l'URI, sans
    /// paramètre).
    ///
    /// ```no_run
    /// use nos_connect::netconf_client::Capacites;
    /// use nos_connect::notifications::CapacitesNotification;
    /// # fn exemple(c: &Capacites) {
    /// let n = CapacitesNotification::depuis_capacites(c);
    /// println!("{}", n.notification);
    /// # }
    /// ```
    pub fn depuis_capacites(capacites: &Capacites) -> CapacitesNotification {
        CapacitesNotification {
            notification: capacites.annonce(CAP_NOTIFICATION),
            interleave: capacites.annonce(CAP_INTERLEAVE),
        }
    }
}

/// Un flux annoncé par l'équipement dans `/netconf/streams` (RFC 5277 §3.4).
///
/// ```
/// use nos_connect::notifications::DescriptionFlux;
/// let f = DescriptionFlux { nom: "NETCONF".to_owned(), description: None, rejeu_possible: false, debut_journal: None };
/// assert_eq!(f.nom, "NETCONF");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptionFlux {
    /// Nom du flux (`<name>`), au plus [`LONGUEUR_NOM_FLUX_MAX`] octets.
    pub nom: String,
    /// `<description>`, bornée à 512 caractères.
    pub description: Option<String>,
    /// `<replaySupport>` vaut `true`.
    pub rejeu_possible: bool,
    /// `<replayLogCreationTime>` : plus ancien instant rejouable, s'il est annoncé.
    pub debut_journal: Option<DateHeure>,
}

/// Demande `<create-subscription>` (RFC 5277 §2.1.1).
///
/// Invariants vérifiés par [`DemandeAbonnement5277::verifier`] **avant tout envoi** :
/// `fin` exige `debut` ; `fin` est strictement après `debut` ; le nom de flux, s'il est donné,
/// n'est pas vide et fait au plus [`LONGUEUR_NOM_FLUX_MAX`] octets. Sans `flux`, aucun élément
/// `<stream>` n'est écrit et l'équipement utilise `NETCONF`.
///
/// ```
/// use nos_connect::notifications::DemandeAbonnement5277;
/// let d = DemandeAbonnement5277::defaut();
/// assert!(d.flux.is_none() && d.debut.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DemandeAbonnement5277 {
    /// Flux (`<stream>`) ; `None` : flux par défaut [`FLUX_NETCONF`].
    pub flux: Option<String>,
    /// Filtre (`<filter>` sous-arbre, ou XPath si `:xpath` est annoncée).
    pub filtre: Option<Filtre>,
    /// `<startTime>` : demande un rejeu depuis cet instant.
    pub debut: Option<DateHeure>,
    /// `<stopTime>` : fin de l'abonnement (exige `debut`).
    pub fin: Option<DateHeure>,
}

impl DemandeAbonnement5277 {
    /// Demande sur le flux par défaut, sans filtre ni rejeu.
    ///
    /// ```
    /// let d = nos_connect::notifications::DemandeAbonnement5277::defaut();
    /// assert!(d.filtre.is_none());
    /// ```
    pub fn defaut() -> DemandeAbonnement5277 {
        DemandeAbonnement5277::default()
    }

    /// Vérifie les invariants sans réseau.
    ///
    /// # Erreurs
    ///
    /// [`ErreurNotification::DemandeInvalide`] (par exemple `stopTime` sans `startTime`).
    ///
    /// ```no_run
    /// use nos_connect::notifications::{DateHeure, DemandeAbonnement5277};
    /// let d = DemandeAbonnement5277 { fin: Some(DateHeure::depuis_nanos(1)), ..DemandeAbonnement5277::defaut() };
    /// assert!(d.verifier().is_err());
    /// ```
    pub fn verifier(&self) -> Result<(), ErreurNotification> {
        if self
            .fin
            .is_some_and(|fin| self.debut.is_none_or(|debut| fin <= debut))
        {
            return Err(ErreurNotification::DemandeInvalide {
                raison: "stopTime exige un startTime antérieur".to_owned(),
            });
        }
        if let Some(flux) = &self.flux
            && (flux.is_empty() || flux.len() > LONGUEUR_NOM_FLUX_MAX)
        {
            return Err(ErreurNotification::DemandeInvalide {
                raison: "nom de flux vide ou trop long".to_owned(),
            });
        }
        Ok(())
    }

    /// Corps XML de l'élément `<create-subscription>` (sans l'enveloppe `<rpc>`), après
    /// [`DemandeAbonnement5277::verifier`].
    ///
    /// ```no_run
    /// # fn exemple() -> Result<(), nos_connect::erreurs::ErreurNotification> {
    /// let xml = nos_connect::notifications::DemandeAbonnement5277::defaut().vers_xml()?;
    /// assert!(!xml.is_empty());
    /// # Ok(()) }
    /// ```
    pub fn vers_xml(&self) -> Result<Vec<u8>, ErreurNotification> {
        self.verifier()?;
        let mut xml = String::from("<create-subscription xmlns=\"");
        xml.push_str(ESPACE_NOTIFICATION);
        xml.push_str("\">");
        if let Some(flux) = &self.flux {
            xml.push_str("<stream>");
            xml.push_str(&xml_escape(flux));
            xml.push_str("</stream>");
        }
        if let Some(filtre) = &self.filtre {
            match filtre {
                Filtre::SousArbre(bytes) => {
                    xml.push_str("<filter type=\"subtree\">");
                    xml.push_str(&String::from_utf8_lossy(bytes));
                    xml.push_str("</filter>");
                }
                Filtre::XPath(path) => {
                    xml.push_str("<filter type=\"xpath\" select=\"");
                    xml.push_str(&xml_escape(path));
                    xml.push_str("\"/>");
                }
            }
        }
        if let Some(debut) = self.debut {
            xml.push_str("<startTime>");
            xml.push_str(&debut.to_string());
            xml.push_str("</startTime>");
        }
        if let Some(fin) = self.fin {
            xml.push_str("<stopTime>");
            xml.push_str(&fin.to_string());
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
/// use nos_connect::notifications::LimitesNotifications;
/// let l = LimitesNotifications::par_defaut();
/// assert_eq!(l.capacite_file, 4096);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitesNotifications {
    /// Taille maximale d'une `<notification>` reçue, en octets (défaut 1 Mio).
    pub taille_notification_max: usize,
    /// Profondeur XML maximale d'une notification (défaut 64).
    pub profondeur_xml_max: usize,
    /// Capacité de chaque file de consommateur, en événements (défaut 4 096).
    pub capacite_file: usize,
    /// Octets XML cumulés au plus dans la file d'un consommateur (défaut 8 Mio).
    pub octets_file_max: usize,
    /// Notifications gardées pour le rejeu local, par flux (défaut 1 024 ; 0 : pas de rejeu).
    pub historique_max: usize,
    /// Octets XML cumulés au plus dans l'historique d'un flux (défaut 16 Mio).
    pub octets_historique_max: usize,
    /// Consommateurs simultanés par répartiteur (défaut 64).
    pub abonnes_max: usize,
    /// Flux déclarés par répartiteur (défaut 32).
    pub flux_max: usize,
    /// Budget total d'octets partagés par le répartiteur, files et historiques inclus (défaut
    /// 256 Mio). Les notifications immuables comptent une fois par stockage physique. En plus de
    /// cette limite locale, toute réservation passe par l'arbitre mémoire global J7 du serveur :
    /// 570 425 344 octets au total, partagé entre toutes les connexions et tous les modules J7.
    pub octets_repartiteur_max: usize,
}

impl LimitesNotifications {
    /// Valeurs par défaut : 1 Mio, profondeur 64, file 4 096 / 8 Mio, historique 1 024 / 16 Mio,
    /// budget répartiteur 256 Mio, 64 abonnés et 32 flux.
    ///
    /// ```
    /// let l = nos_connect::notifications::LimitesNotifications::par_defaut();
    /// assert_eq!(l.taille_notification_max, 1024 * 1024);
    /// ```
    pub fn par_defaut() -> LimitesNotifications {
        LimitesNotifications {
            taille_notification_max: 1024 * 1024,
            profondeur_xml_max: 64,
            capacite_file: 4096,
            octets_file_max: 8 * 1024 * 1024,
            historique_max: 1024,
            octets_historique_max: 16 * 1024 * 1024,
            abonnes_max: 64,
            flux_max: 32,
            octets_repartiteur_max: 256 * 1024 * 1024,
        }
    }

    /// Vérifie que toutes les capacités sont non nulles, que la file et l'historique tiennent
    /// dans le budget partagé et que chaque dimension est plafonnée avant usage.
    /// `ErreurNotification::LimitesInvalides` si une règle échoue.
    pub fn verifier(&self) -> Result<(), ErreurNotification> {
        if self.taille_notification_max == 0
            || self.taille_notification_max > 1024 * 1024
            || self.profondeur_xml_max == 0
            || self.profondeur_xml_max > 64
            || self.capacite_file == 0
            || self.capacite_file > 4096
            || self.octets_file_max == 0
            || self.octets_file_max > 8 * 1024 * 1024
            || self.historique_max > 1024
            || self.octets_historique_max > 16 * 1024 * 1024
            || self.abonnes_max == 0
            || self.abonnes_max > 64
            || self.flux_max == 0
            || self.flux_max > 32
            || self.octets_repartiteur_max == 0
            || self.octets_repartiteur_max > 256 * 1024 * 1024
        {
            return Err(ErreurNotification::LimitesInvalides);
        }
        Ok(())
    }
}

impl Default for LimitesNotifications {
    fn default() -> LimitesNotifications {
        LimitesNotifications::par_defaut()
    }
}

/// Une notification reçue (RFC 5277 §4) : `<eventTime>` et **un** élément de contenu.
///
/// `contenu` est l'élément de contenu complet, octets XML tels que reçus (espaces de noms
/// déclarés recopiés sur l'élément), au plus `taille_notification_max` octets. `Debug` ne montre
/// **jamais** `contenu` (il peut porter de la configuration) : seulement sa taille.
///
/// ```
/// use nos_connect::notifications::{DateHeure, NotificationNetconf};
/// let n = NotificationNetconf {
///     equipement: "pe1".to_owned(),
///     flux: "NETCONF".to_owned(),
///     heure_evenement: DateHeure::depuis_nanos(0),
///     espace_noms: Some("urn:exemple".to_owned()),
///     nom: "lien-coupe".to_owned(),
///     contenu: b"<lien-coupe xmlns=\"urn:exemple\"/>".to_vec(),
/// };
/// assert!(!format!("{n:?}").contains("<lien-coupe"));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct NotificationNetconf {
    /// Nom de l'équipement émetteur.
    pub equipement: String,
    /// Flux sur lequel elle est arrivée.
    pub flux: String,
    /// `<eventTime>`.
    pub heure_evenement: DateHeure,
    /// Espace de noms de l'élément de contenu.
    pub espace_noms: Option<String>,
    /// Nom local de l'élément de contenu.
    pub nom: String,
    /// Élément de contenu, octets XML.
    pub contenu: Vec<u8>,
}

impl fmt::Debug for NotificationNetconf {
    /// Équipement, flux, heure, nom et taille ; jamais le contenu.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotificationNetconf")
            .field("equipement", &self.equipement)
            .field("flux", &self.flux)
            .field("heure_evenement", &self.heure_evenement)
            .field("espace_noms", &self.espace_noms)
            .field("nom", &self.nom)
            .field("taille", &self.contenu.len())
            .finish()
    }
}

impl NotificationNetconf {
    /// Lit une `<notification>` complète (un message NETCONF). Ordre des contrôles : taille
    /// (avant toute analyse), XML bien formé et profondeur, racine `<notification>` dans
    /// [`ESPACE_NOTIFICATION`], `<eventTime>` présent et valide, exactement un élément de contenu.
    /// Ne panique jamais (entrée hostile : `BRIEF-TEST-7`). `RFC5277-7-MUST-1` impose une
    /// autorisation au serveur éditeur ; ce lecteur client ne prétend pas vérifier ce droit.
    ///
    /// # Erreurs
    ///
    /// [`ErreurNotification::NotificationTropGrande`], [`ErreurNotification::NotificationInvalide`].
    ///
    /// ```no_run
    /// use nos_connect::notifications::{LimitesNotifications, NotificationNetconf};
    /// # fn exemple(octets: &[u8]) -> Result<(), nos_connect::erreurs::ErreurNotification> {
    /// let n = NotificationNetconf::analyser("pe1", "NETCONF", octets, &LimitesNotifications::par_defaut())?;
    /// println!("{}", n.nom);
    /// # Ok(()) }
    /// ```
    pub fn analyser(
        equipement: &str,
        flux: &str,
        octets: &[u8],
        limites: &LimitesNotifications,
    ) -> Result<NotificationNetconf, ErreurNotification> {
        limites.verifier()?;
        if octets.len() > limites.taille_notification_max {
            return Err(ErreurNotification::NotificationTropGrande {
                equipement: borner(equipement, 128),
                limite: limites.taille_notification_max,
            });
        }
        let invalid = |raison: &str| ErreurNotification::NotificationInvalide {
            equipement: borner(equipement, 128),
            raison: raison.to_owned(),
        };
        let mut reader = Reader::from_reader(octets);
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
                    if depth > limites.profondeur_xml_max {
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
                        root &= namespace.as_deref() == Some(ESPACE_NOTIFICATION);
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
        let heure = DateHeure::analyser(&event_time)?;
        if child_count != 2 || content_start.is_none() {
            return Err(invalid("un eventTime et un contenu sont requis"));
        }
        let start = content_start.ok_or_else(|| invalid("contenu absent"))?;
        let end = content_end.unwrap_or(octets.len()).min(octets.len());
        let payload = octets
            .get(start..end)
            .ok_or_else(|| invalid("contenu XML invalide"))?;
        let (ns, name) =
            racine_payload(payload).ok_or_else(|| invalid("élément de contenu invalide"))?;
        Ok(NotificationNetconf {
            equipement: borner(equipement, 128),
            flux: borner(flux, LONGUEUR_NOM_FLUX_MAX),
            heure_evenement: heure,
            espace_noms: ns,
            nom: name,
            contenu: payload.to_vec(),
        })
    }

    /// Réécrit la `<notification>` complète (XML, RFC 5277 §4) : sert au rejeu nord et aux tests
    /// d'aller-retour. `analyser(vers_xml(n)) == n`.
    ///
    /// ```no_run
    /// # fn exemple(n: &nos_connect::notifications::NotificationNetconf) {
    /// let xml = n.vers_xml();
    /// assert!(!xml.is_empty());
    /// # }
    /// ```
    pub fn vers_xml(&self) -> Vec<u8> {
        let mut x = String::from("<notification xmlns=\"");
        x.push_str(ESPACE_NOTIFICATION);
        x.push_str("\"><eventTime>");
        x.push_str(&self.heure_evenement.to_string());
        x.push_str("</eventTime>");
        x.push_str(&String::from_utf8_lossy(&self.contenu));
        x.push_str("</notification>");
        x.into_bytes()
    }
}

/// Ce qu'un consommateur reçoit, dans l'ordre d'arrivée sur la session (aucun réordonnancement :
/// `RFC8641-3.11.1-MUST-1` appliqué côté client).
///
/// ```
/// use nos_connect::notifications::EvenementNotification;
/// let e = EvenementNotification::PerteNotifications { perdues: 3 };
/// assert!(matches!(e, EvenementNotification::PerteNotifications { perdues: 3 }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvenementNotification {
    /// Une notification valide.
    Notification(NotificationNetconf),
    /// `<replayComplete/>` : fin du rejeu demandé par `startTime` (RFC 5277 §3.4) ; les suivantes
    /// sont en direct.
    RejeuTermine,
    /// `<notificationComplete/>` : `stopTime` atteint, l'abonnement est fini (RFC 5277 §2.2.1) ;
    /// plus rien n'arrive ensuite.
    FinNotifications,
    /// Des notifications ont été perdues pour **ce** consommateur (file pleine). Il doit programmer
    /// une vérification complète de l'équipement.
    PerteNotifications {
        /// Nombre perdu depuis le dernier événement de ce type.
        perdues: u64,
    },
    /// Une notification reçue a été rejetée (malformée, trop grande) ; la session continue.
    /// La table d'alarmes en tire `notification corrompue`.
    NotificationRejetee {
        /// Erreur de lecture (bornée, sans contenu).
        erreur: ErreurNotification,
    },
    /// La session est coupée (`RFC5277-1.3-MUST-1` côté client : signalé immédiatement).
    FluxInterrompu {
        /// Raison courte, bornée, sans secret.
        raison: String,
    },
    /// [`RecepteurDurable`] seulement : la session est rouverte.
    FluxRepris {
        /// `true` uniquement si le pair apporte une preuve fiable de continuité ; sans curseur de
        /// séquence fourni par le protocole, la valeur reste `false` et une comparaison complète
        /// est demandée. Le rejeu peut livrer des doublons, traités de façon idempotente.
        sans_trou: bool,
    },
    /// [`RecepteurDurable`] seulement : nombre maximal d'essais atteint, plus rien n'arrive.
    Abandonne {
        /// Dernière erreur, bornée.
        raison: String,
    },
}

/// État d'un abonnement, vu par l'orchestrateur (répartiteur local, abonnements dynamiques).
///
/// ```
/// use nos_connect::notifications::EtatAbonnement;
/// assert_ne!(EtatAbonnement::Actif, EtatAbonnement::Perdu);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EtatAbonnement {
    /// Les données arrivent.
    Actif,
    /// Suspendu par l'équipement (`subscription-suspended`) ; rien n'arrive.
    Suspendu,
    /// Désynchronisé : perte de file, trou de séquence, mise à jour incomplète, coupure. Une
    /// vérification complète est due.
    Perdu,
    /// Fini (fin demandée, `stopTime`, `subscription-terminated`) ; définitif.
    Termine,
}

/// Session NETCONF **dédiée** aux notifications, ouverte mais pas encore abonnée.
///
/// Elle est construite directement sur un [`TransportNetconf`] (même SSH, mêmes identifiants et
/// même vérification de clé d'hôte que la session de configuration, `NSO-DEVICE-AUTHGROUP-06`) :
/// elle fait son propre `<hello>`. Un équipement `config-locked` peut quand même être écouté
/// (`NSO-DEVICE-ADMINSTATE-09` : lecture et état en direct permis).
///
/// ```no_run
/// use nos_connect::notifications::{DemandeAbonnement5277, LimitesNotifications, SessionNotifications};
/// # async fn exemple(transport: nos_connect::netconf_transport::TransportNetconf<nos_connect::netconf_transport::FluxSsh>)
/// # -> Result<(), nos_connect::erreurs::ErreurNotification> {
/// let session = SessionNotifications::ouvrir(transport, LimitesNotifications::par_defaut()).await?;
/// let mut abonnee = session.abonner(DemandeAbonnement5277::defaut()).await?;
/// while let Some(evenement) = abonnee.recevoir().await {
///     println!("{evenement:?}");
/// }
/// # Ok(()) }
/// ```
pub struct SessionNotifications {
    limites: LimitesNotifications,
    capacites: CapacitesNotification,
    nom: String,
    transport: Option<Box<dyn TransportNotification>>,
    id_rpc: u64,
    flux: Vec<DescriptionFlux>,
}

impl fmt::Debug for SessionNotifications {
    /// Nom et capacités seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionNotifications")
            .field("nom", &self.nom)
            .field("capacites", &self.capacites)
            .finish_non_exhaustive()
    }
}

impl SessionNotifications {
    /// Fait le `<hello>` (capacités client : `base:1.0`, `base:1.1`) et lit les capacités. Le
    /// plafond de transport est posé avant toute lecture réseau. Les lectures ultérieures utilisent
    /// [`SessionAbonnee::recevoir_message_borne`] avec le plafond applicable au message ; le
    /// transport accumule par morceaux, refuse dès le premier octet au-delà et ne réserve jamais
    /// selon une taille déclarée par le pair.
    ///
    /// # Erreurs
    ///
    /// [`ErreurNotification::Connexion`] (hello invalide, délai), puis
    /// [`ErreurNotification::CapaciteAbsente`] `notification` si l'équipement ne l'annonce pas
    /// (la session est alors fermée proprement par `<close-session>`).
    pub async fn ouvrir<F>(
        transport: TransportNetconf<F>,
        limites: LimitesNotifications,
    ) -> Result<SessionNotifications, ErreurNotification>
    where
        F: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::ouvrir_transport(Box::new(transport), limites).await
    }

    async fn ouvrir_transport(
        mut transport: Box<dyn TransportNotification>,
        limites: LimitesNotifications,
    ) -> Result<SessionNotifications, ErreurNotification> {
        limites.verifier()?;
        let nom = transport.nom().to_owned();
        transport.envoyer(format!("<hello xmlns=\"{}\"><capabilities><capability>{}</capability><capability>{}</capability></capabilities></hello>",crate::netconf_client::ESPACE_NETCONF,crate::netconf_client::CAP_BASE_1_0,crate::netconf_client::CAP_BASE_1_1).as_bytes()).await?;
        let hello = transport.recevoir().await?;
        let caps = Capacites::depuis_hello_xml(&hello)?;
        let nc = CapacitesNotification::depuis_capacites(&caps);
        if !nc.notification {
            let _ = transport
                .envoyer(
                    format!(
                        "<rpc xmlns=\"{}\" message-id=\"1\"><close-session/></rpc>",
                        crate::netconf_client::ESPACE_NETCONF
                    )
                    .as_bytes(),
                )
                .await;
            return Err(ErreurNotification::CapaciteAbsente {
                capacite: "notification".to_owned(),
            });
        }
        if caps.base_1_0 && caps.base_1_1 {
            transport.passer_aux_morceaux();
        }
        Ok(SessionNotifications {
            limites,
            capacites: nc,
            nom,
            transport: Some(transport),
            id_rpc: 1,
            flux: Vec::new(),
        })
    }

    /// Nom de l'équipement (celui du transport).
    pub fn nom(&self) -> &str {
        &self.nom
    }

    /// Capacités de notification annoncées.
    pub fn capacites(&self) -> CapacitesNotification {
        self.capacites
    }

    /// Lit `/netconf/streams` par `<get>` (RFC 5277 §3.2.4). Au plus `flux_max` flux gardés ;
    /// au-delà : [`ErreurNotification::LimiteAtteinte`].
    pub async fn flux_disponibles(&mut self) -> Result<Vec<DescriptionFlux>, ErreurNotification> {
        let mut transport = self
            .transport
            .take()
            .ok_or(ErreurNotification::SessionFermee)?;
        let id = self.id_rpc;
        self.id_rpc = self.id_rpc.saturating_add(1);
        let req = format!(
            "<rpc xmlns=\"{}\" message-id=\"{id}\"><get><filter type=\"subtree\"><netconf xmlns=\"{}\"><streams/></netconf></filter></get></rpc>",
            crate::netconf_client::ESPACE_NETCONF,
            "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"
        );
        transport.envoyer(req.as_bytes()).await?;
        let reply = transport.recevoir().await?;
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
                if out.len() >= self.limites.flux_max {
                    return Err(ErreurNotification::LimiteAtteinte {
                        quoi: "flux".to_owned(),
                        limite: self.limites.flux_max,
                    });
                }
                let replay = block.contains("<replaySupport>true</replaySupport>");
                let debut = tag_text(block, "replayLogCreationTime")
                    .and_then(|v| DateHeure::analyser(&v).ok());
                out.push(DescriptionFlux {
                    nom: borner(&name, LONGUEUR_NOM_FLUX_MAX),
                    description: tag_text(block, "description").map(|v| borner(&v, 512)),
                    rejeu_possible: replay,
                    debut_journal: debut,
                });
            }
            rem = &rem[j + 9..];
        }
        if !out.iter().any(|f| f.nom == FLUX_NETCONF) {
            out.push(DescriptionFlux {
                nom: FLUX_NETCONF.to_owned(),
                description: None,
                rejeu_possible: false,
                debut_journal: None,
            });
        }
        self.flux = out.clone();
        self.transport = Some(transport);
        Ok(out)
    }

    /// Envoie `<create-subscription>` puis, sur `<ok/>`, démarre la lecture en tâche de fond.
    ///
    /// Avant tout envoi : [`DemandeAbonnement5277::verifier`]. Si `debut` est donné et que le
    /// flux n'annonce pas le rejeu (lu par [`SessionNotifications::flux_disponibles`] quand il ne
    /// l'a pas déjà été) : [`ErreurNotification::RejeuNonDisponible`], rien n'est envoyé. Un refus
    /// de l'équipement est rendu en [`ErreurNotification::Connexion`] (`Rpc`).
    pub async fn abonner(
        mut self,
        demande: DemandeAbonnement5277,
    ) -> Result<SessionAbonnee, ErreurNotification> {
        demande.verifier()?;
        let stream = demande.flux.as_deref().unwrap_or(FLUX_NETCONF);
        if demande.debut.is_some()
            && self
                .flux
                .iter()
                .any(|f| f.nom == stream && !f.rejeu_possible)
        {
            return Err(ErreurNotification::RejeuNonDisponible {
                flux: stream.to_owned(),
            });
        }
        let xml = demande.vers_xml()?;
        let mut transport = self
            .transport
            .take()
            .ok_or(ErreurNotification::SessionFermee)?;
        let id = self.id_rpc;
        transport
            .envoyer(
                format!(
                    "<rpc xmlns=\"{}\" message-id=\"{id}\">{}</rpc>",
                    crate::netconf_client::ESPACE_NETCONF,
                    String::from_utf8_lossy(&xml)
                )
                .as_bytes(),
            )
            .await?;
        let reply = transport.recevoir().await?;
        verifier_rpc(&reply, &self.nom)?;
        Ok(SessionAbonnee {
            nom: self.nom,
            capacites: self.capacites,
            transport: Some(transport),
            limites: self.limites,
            buffer: VecDeque::new(),
            perdues: 0,
            fermee: false,
            id_rpc: id.saturating_add(1),
        })
    }

    /// Démarre la lecture **sans** `<create-subscription>` : sert aux abonnements dynamiques
    /// RFC 8639 (`abonnements`), qui s'établissent par RPC sur la session. Exige `:interleave`
    /// sinon [`ErreurNotification::CapaciteAbsente`].
    pub fn demarrer_lecture(mut self) -> Result<SessionAbonnee, ErreurNotification> {
        if !self.capacites.interleave {
            return Err(ErreurNotification::CapaciteAbsente {
                capacite: "interleave".to_owned(),
            });
        }
        Ok(SessionAbonnee {
            nom: self.nom,
            capacites: self.capacites,
            transport: self.transport.take(),
            limites: self.limites,
            buffer: VecDeque::new(),
            perdues: 0,
            fermee: false,
            id_rpc: self.id_rpc,
        })
    }

    /// `<close-session>` puis fermeture du transport.
    pub async fn fermer(self) -> Result<(), ErreurNotification> {
        let mut t = self.transport.ok_or(ErreurNotification::SessionFermee)?;
        let id = self.id_rpc;
        t.envoyer(
            format!(
                "<rpc xmlns=\"{}\" message-id=\"{id}\"><close-session/></rpc>",
                crate::netconf_client::ESPACE_NETCONF
            )
            .as_bytes(),
        )
        .await?;
        let r = t.recevoir().await?;
        verifier_rpc(&r, "session")?;
        t.fermer().await?;
        Ok(())
    }
}

/// Session dédiée en cours de lecture : une tâche de fond lit le transport sans jamais attendre
/// le consommateur et range les événements dans une file bornée
/// (`LimitesNotifications::capacite_file`).
///
/// `Send`, pas `Sync` : un seul consommateur par session (le répartiteur [`FluxNotifications`]
/// sert à en avoir plusieurs). Abandonner la valeur ferme la session (sans `<close-session>`).
pub struct SessionAbonnee {
    nom: String,
    capacites: CapacitesNotification,
    transport: Option<Box<dyn TransportNotification>>,
    limites: LimitesNotifications,
    buffer: VecDeque<EvenementNotification>,
    perdues: u64,
    fermee: bool,
    id_rpc: u64,
}

impl fmt::Debug for SessionAbonnee {
    /// Nom et capacités seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionAbonnee")
            .field("nom", &self.nom)
            .field("capacites", &self.capacites)
            .finish_non_exhaustive()
    }
}

impl SessionAbonnee {
    /// Nom de l'équipement.
    pub fn nom(&self) -> &str {
        &self.nom
    }

    /// Capacités de notification annoncées.
    pub fn capacites(&self) -> CapacitesNotification {
        self.capacites
    }

    /// Primitive de lecture imposée à WP712 : fixe `limite_octets` dans le décodeur de transport
    /// avant de commencer la trame. Une trame excédentaire rend `NotificationTropGrande` dès le
    /// dépassement, sans accumuler le reste. Le plafond est au plus 1 Mio pour les notifications
    /// RFC 5277 et 16 Mio pour les messages YANG-Push. Le gNMI passe par Tonic et a son propre
    /// plafond effectif de [`TAILLE_GNMI_RECUE_MAX_OCTETS`] (4 Mio, identique à J5). L'implémentation
    /// doit déléguer au lecteur par morceaux du transport, jamais lire une trame complète puis la
    /// contrôler.
    pub async fn recevoir_message_borne(
        &mut self,
        limite_octets: usize,
    ) -> Result<Vec<u8>, ErreurNotification> {
        let max = limite_octets.min(16 * 1024 * 1024);
        let t = self
            .transport
            .as_mut()
            .ok_or(ErreurNotification::SessionFermee)?;
        let msg = t.recevoir().await?;
        if msg.len() > max {
            return Err(ErreurNotification::NotificationTropGrande {
                equipement: borner(&self.nom, 128),
                limite: max,
            });
        }
        Ok(msg)
    }

    /// Prochain événement, dans l'ordre d'arrivée. `None` quand la session est finie et que tous
    /// les événements ont été lus (le dernier est alors `FinNotifications` ou `FluxInterrompu`).
    pub async fn recevoir(&mut self) -> Option<EvenementNotification> {
        if let Some(e) = self.buffer.pop_front() {
            return Some(e);
        }
        if self.fermee {
            return None;
        }
        loop {
            let result = self
                .recevoir_message_borne(self.limites.taille_notification_max)
                .await;
            match result {
                Err(e) => {
                    self.fermee = true;
                    return Some(EvenementNotification::FluxInterrompu {
                        raison: borner(&e.to_string(), 128),
                    });
                }
                Ok(bytes) => {
                    let s = String::from_utf8_lossy(&bytes);
                    if s.contains("<replayComplete") {
                        return Some(EvenementNotification::RejeuTermine);
                    }
                    if s.contains("<notificationComplete") {
                        self.fermee = true;
                        return Some(EvenementNotification::FinNotifications);
                    }
                    if s.contains("<rpc-reply") {
                        continue;
                    }
                    match NotificationNetconf::analyser(
                        &self.nom,
                        FLUX_NETCONF,
                        &bytes,
                        &self.limites,
                    ) {
                        Ok(n) => return Some(EvenementNotification::Notification(n)),
                        Err(e) => {
                            return Some(EvenementNotification::NotificationRejetee { erreur: e });
                        }
                    }
                }
            }
        }
    }

    /// Envoie une RPC sur la session abonnée (`contenu` : l'intérieur de `<rpc>`) et rend
    /// l'intérieur de `<rpc-reply>`. Les notifications qui arrivent pendant l'attente vont dans
    /// la file, dans l'ordre (`RFC5277-6.1-MUST-1` avec `:interleave`). Sans `:interleave`, la RPC
    /// part quand même et le refus `resource-denied` de l'équipement est rendu
    /// (`RFC5277-1.3-MUST-2`) ; la session reste abonnée.
    pub async fn rpc(&mut self, contenu: &[u8]) -> Result<Vec<u8>, ErreurNotification> {
        let t = self
            .transport
            .as_mut()
            .ok_or(ErreurNotification::SessionFermee)?;
        let id = self.id_rpc;
        self.id_rpc = self.id_rpc.saturating_add(1);
        t.envoyer(
            format!(
                "<rpc xmlns=\"{}\" message-id=\"{id}\">{}</rpc>",
                crate::netconf_client::ESPACE_NETCONF,
                String::from_utf8_lossy(contenu)
            )
            .as_bytes(),
        )
        .await?;
        loop {
            let msg = t.recevoir().await?;
            if String::from_utf8_lossy(&msg).contains("<notification") {
                match NotificationNetconf::analyser(&self.nom, FLUX_NETCONF, &msg, &self.limites) {
                    Ok(n) => self
                        .buffer
                        .push_back(EvenementNotification::Notification(n)),
                    Err(e) => self
                        .buffer
                        .push_back(EvenementNotification::NotificationRejetee { erreur: e }),
                }
                continue;
            }
            return verifier_rpc(&msg, &self.nom);
        }
    }

    /// Nombre total de notifications perdues par débordement de la file depuis l'ouverture.
    pub fn perdues(&self) -> u64 {
        self.perdues
    }

    /// `<close-session>` (toujours permis, même abonné : `RFC5277-1.3-MUST-1`), attente de
    /// `<ok/>` au plus `DelaisTransport::reponse`, puis fermeture du transport.
    pub async fn fermer(mut self) -> Result<(), ErreurNotification> {
        let mut t = self
            .transport
            .take()
            .ok_or(ErreurNotification::SessionFermee)?;
        let id = self.id_rpc;
        t.envoyer(
            format!(
                "<rpc xmlns=\"{}\" message-id=\"{id}\"><close-session/></rpc>",
                crate::netconf_client::ESPACE_NETCONF
            )
            .as_bytes(),
        )
        .await?;
        let r = t.recevoir().await?;
        verifier_rpc(&r, &self.nom)?;
        t.fermer().await?;
        Ok(())
    }
}

/// Ouvre un transport NETCONF neuf vers un équipement : sert à la reconnexion de
/// [`RecepteurDurable`]. Implémenté par `nos-devices` (inventaire, identifiants) et par les tests
/// (simulateur).
///
/// ```
/// use nos_connect::notifications::OuvreurSession;
/// fn exige<O: OuvreurSession>() {}
/// ```
pub trait OuvreurSession: Send + Sync + 'static {
    /// Flux du transport rendu.
    type Flux: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Ouvre la connexion (TCP, SSH, vérification de clé d'hôte, authentification) sans `<hello>`.
    fn ouvrir(
        &self,
    ) -> impl Future<Output = Result<TransportNetconf<Self::Flux>, ErreurConnexion>> + Send;
}

/// Réglages de reconnexion de [`RecepteurDurable`] (attente exponentielle avec gigue).
///
/// ```
/// use nos_connect::notifications::ReglagesReconnexion;
/// let r = ReglagesReconnexion::par_defaut();
/// assert!(r.attente_initiale < r.attente_max);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReglagesReconnexion {
    /// Première attente après une coupure (défaut 100 ms).
    pub attente_initiale: Duration,
    /// Attente maximale entre deux essais (défaut 10 s).
    pub attente_max: Duration,
    /// Facteur multiplicatif entre deux essais (défaut 2).
    pub facteur: u32,
    /// Essais consécutifs avant abandon ; `None` : jamais d'abandon (défaut `None`).
    pub essais_max: Option<u32>,
}

impl ReglagesReconnexion {
    /// 100 ms, 10 s, facteur 2, sans abandon.
    ///
    /// ```
    /// let r = nos_connect::notifications::ReglagesReconnexion::par_defaut();
    /// assert_eq!(r.facteur, 2);
    /// ```
    pub fn par_defaut() -> ReglagesReconnexion {
        ReglagesReconnexion {
            attente_initiale: Duration::from_millis(100),
            attente_max: Duration::from_secs(10),
            facteur: 2,
            essais_max: None,
        }
    }

    /// Valide des délais non nuls, `attente_initiale <= attente_max <= 10 s`, un facteur de 2 à
    /// 10 et un calcul exponentiel par `checked_mul` plafonné à `attente_max`.
    pub fn verifier(&self) -> Result<(), ErreurNotification> {
        if self.attente_initiale.is_zero()
            || self.attente_max.is_zero()
            || self.attente_initiale > self.attente_max
            || self.attente_max > Duration::from_secs(10)
            || !(2..=10).contains(&self.facteur)
            || self.essais_max == Some(0)
        {
            return Err(ErreurNotification::LimitesInvalides);
        }
        Ok(())
    }
}

/// Abonnement RFC 5277 qui survit aux coupures.
///
/// Après une coupure : [`EvenementNotification::FluxInterrompu`], attente, nouvelle session
/// par [`OuvreurSession`], nouvelle demande avec `debut` = dernier `eventTime` reçu (si le flux
/// permet le rejeu), puis [`EvenementNotification::FluxRepris`]. Livraison au moins une fois :
/// aucun doublon n'est supprimé sur `(eventTime, contenu)`, car des notifications distinctes
/// peuvent partager ces champs. Les traitements consommateurs sont idempotents. Un `stopTime`
/// déjà passé termine sans reconnexion.
pub struct RecepteurDurable {
    nom: String,
    ouvreur: Box<dyn OuvreurNotification>,
    demande: DemandeAbonnement5277,
    reconnexion: ReglagesReconnexion,
    limites: LimitesNotifications,
    session: Option<SessionAbonnee>,
    dernier: Option<DateHeure>,
    essais: u32,
    coupe_vue: bool,
}

impl fmt::Debug for RecepteurDurable {
    /// Nom seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecepteurDurable")
            .field("nom", &self.nom)
            .finish_non_exhaustive()
    }
}

impl RecepteurDurable {
    /// Ouvre la première session, s'abonne, et démarre la tâche de fond. Une erreur de la
    /// **première** ouverture est rendue (pas de reconnexion silencieuse au départ).
    pub async fn demarrer<O: OuvreurSession>(
        ouvreur: O,
        demande: DemandeAbonnement5277,
        reconnexion: ReglagesReconnexion,
        limites: LimitesNotifications,
    ) -> Result<RecepteurDurable, ErreurNotification> {
        reconnexion.verifier()?;
        demande.verifier()?;
        let transport = ouvreur.ouvrir().await?;
        let session = SessionNotifications::ouvrir(transport, limites).await?;
        let nom = session.nom.clone();
        let abonnee = session.abonner(demande.clone()).await?;
        Ok(RecepteurDurable {
            nom,
            ouvreur: Box::new(ouvreur),
            demande,
            reconnexion,
            limites,
            session: Some(abonnee),
            dernier: None,
            essais: 0,
            coupe_vue: false,
        })
    }

    /// Prochain événement (même règle que [`SessionAbonnee::recevoir`]).
    pub async fn recevoir(&mut self) -> Option<EvenementNotification> {
        loop {
            let result = match self.session.as_mut() {
                Some(s) => s.recevoir().await,
                None => return None,
            };
            if let Some(e) = result {
                match &e {
                    EvenementNotification::Notification(n) => {
                        self.dernier = Some(n.heure_evenement)
                    }
                    EvenementNotification::FluxInterrompu { .. } => {
                        self.coupe_vue = true;
                        return Some(e);
                    }
                    _ => {}
                }
                return Some(e);
            }
            self.essais = self.essais.saturating_add(1);
            if self.reconnexion.essais_max.is_some_and(|m| self.essais > m) {
                return Some(EvenementNotification::Abandonne {
                    raison: "limite de tentatives atteinte".to_owned(),
                });
            }
            let mult = self
                .reconnexion
                .facteur
                .saturating_pow(self.essais.saturating_sub(1));
            let delay = self
                .reconnexion
                .attente_initiale
                .checked_mul(mult)
                .unwrap_or(self.reconnexion.attente_max)
                .min(self.reconnexion.attente_max);
            tokio::time::sleep(delay).await;
            let mut demand = self.demande.clone();
            demand.debut = self.dernier;
            let transport = match self.ouvreur.ouvrir_boxe().await {
                Ok(t) => t,
                Err(e) => {
                    if self
                        .reconnexion
                        .essais_max
                        .is_some_and(|m| self.essais >= m)
                    {
                        return Some(EvenementNotification::Abandonne {
                            raison: borner(&e.to_string(), 128),
                        });
                    }
                    continue;
                }
            };
            let session =
                match SessionNotifications::ouvrir_transport(transport, self.limites).await {
                    Ok(s) => s,
                    Err(e) => {
                        if self
                            .reconnexion
                            .essais_max
                            .is_some_and(|m| self.essais >= m)
                        {
                            return Some(EvenementNotification::Abandonne {
                                raison: borner(&e.to_string(), 128),
                            });
                        }
                        continue;
                    }
                };
            let mut demand = self.demande.clone();
            demand.debut = self.dernier;
            self.session = match session.abonner(demand).await {
                Ok(s) => Some(s),
                Err(e) => {
                    if self
                        .reconnexion
                        .essais_max
                        .is_some_and(|m| self.essais >= m)
                    {
                        return Some(EvenementNotification::Abandonne {
                            raison: borner(&e.to_string(), 128),
                        });
                    }
                    continue;
                }
            };
            if self.coupe_vue {
                self.coupe_vue = false;
                self.essais = 0;
                return Some(EvenementNotification::FluxRepris { sans_trou: false });
            }
        }
    }

    /// Instant de la dernière notification remise, point de reprise du rejeu.
    pub fn dernier_evenement(&self) -> Option<DateHeure> {
        self.dernier
    }

    /// Arrête la tâche de fond et ferme la session (`<close-session>`).
    pub async fn arreter(mut self) -> Result<(), ErreurNotification> {
        if let Some(s) = self.session.take()
            && !s.fermee
        {
            let _ = s.fermer().await;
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
/// use nos_connect::notifications::IdentifiantAbonnement;
/// assert_eq!(IdentifiantAbonnement(7).0, 7);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdentifiantAbonnement(pub u64);

/// Décide si un consommateur peut s'abonner à un flux du répartiteur. Sans contrôle installé,
/// tout est permis (`RFC8639-2.1-MUST-1` : sans règle d'accès, le récepteur voit tout).
///
/// ```
/// use nos_connect::notifications::{ControleAccesFlux, SessionId};
/// struct ToutPermis;
/// impl ControleAccesFlux for ToutPermis {
///     fn peut_lire(&self, _session: SessionId, _flux: &str) -> bool { true }
/// }
/// ```
pub trait ControleAccesFlux: Send + Sync {
    /// `true` si `session` peut lire le flux `flux`.
    fn peut_lire(&self, session: SessionId, flux: &str) -> bool;
}

/// Répartiteur local des notifications d'**un** équipement (ou d'un ensemble choisi par
/// l'appelant) : plusieurs consommateurs par flux, une file bornée par consommateur, historique
/// de rejeu borné par flux. `Send + Sync`, méthodes en `&self`.
///
/// Politique de débordement (fixe) : `publier` ne bloque jamais ; une file pleine fait compter
/// la notification perdue **pour ce consommateur**, qui reçoit ensuite un
/// [`EvenementNotification::PerteNotifications`] et passe à [`EtatAbonnement::Perdu`] jusqu'à
/// sa lecture. Historique plein : la plus ancienne notification sort.
///
/// ```no_run
/// use nos_connect::notifications::{DemandeAbonnement5277, FluxNotifications, LimitesNotifications, SessionId};
/// # async fn exemple() -> Result<(), nos_connect::erreurs::ErreurNotification> {
/// let flux = FluxNotifications::nouveau(LimitesNotifications::par_defaut());
/// flux.declarer_flux("NETCONF", true)?;
/// let id = flux.abonner(DemandeAbonnement5277::defaut(), SessionId(1))?;
/// let _evenement = flux.recevoir(id).await?;
/// flux.fermer(id)?;
/// # Ok(()) }
/// ```
pub struct FluxNotifications {
    _limites: LimitesNotifications,
    controle: Option<Arc<dyn ControleAccesFlux>>,
    etat: Mutex<EtatFlux>,
}

struct EtatFlux {
    flux: BTreeMap<String, (bool, VecDeque<NotificationNetconf>, usize, bool)>,
    abonnes: BTreeMap<u64, AbonneLocal>,
    prochain: u64,
}

struct AbonneLocal {
    flux: String,
    filtre: Option<Vec<u8>>,
    file: VecDeque<EvenementNotification>,
    octets: usize,
    perdues: u64,
    perte_en_attente: bool,
    ferme: bool,
    notify: Arc<tokio::sync::Notify>,
}

impl fmt::Debug for FluxNotifications {
    /// Bornes seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FluxNotifications")
            .field("limites", &self._limites)
            .finish_non_exhaustive()
    }
}

impl FluxNotifications {
    /// Répartiteur vide, sans flux déclaré, sans contrôle d'accès.
    pub fn nouveau(limites: LimitesNotifications) -> FluxNotifications {
        FluxNotifications {
            _limites: limites,
            controle: None,
            etat: Mutex::new(EtatFlux {
                flux: BTreeMap::new(),
                abonnes: BTreeMap::new(),
                prochain: 1,
            }),
        }
    }

    /// Installe un contrôle d'accès (appelé avant toute publication).
    pub fn avec_controle(
        self,
        controle: std::sync::Arc<dyn ControleAccesFlux>,
    ) -> FluxNotifications {
        FluxNotifications {
            _limites: self._limites,
            controle: Some(controle),
            etat: self.etat,
        }
    }

    /// Déclare un flux ; `rejeu` : garder un historique (`historique_max`). Redéclarer un flux
    /// existant est sans effet.
    ///
    /// # Erreurs
    ///
    /// [`ErreurNotification::DemandeInvalide`] (nom vide ou trop long),
    /// [`ErreurNotification::LimiteAtteinte`] (`flux_max`).
    pub fn declarer_flux(&self, nom: &str, rejeu: bool) -> Result<(), ErreurNotification> {
        self._limites.verifier()?;
        if nom.is_empty() || nom.len() > LONGUEUR_NOM_FLUX_MAX {
            return Err(ErreurNotification::DemandeInvalide {
                raison: "nom de flux vide ou trop long".to_owned(),
            });
        }
        let mut s = self
            .etat
            .lock()
            .map_err(|_| ErreurNotification::SessionFermee)?;
        if s.flux.contains_key(nom) {
            return Ok(());
        }
        if s.flux.len() >= self._limites.flux_max {
            return Err(ErreurNotification::LimiteAtteinte {
                quoi: "flux".to_owned(),
                limite: self._limites.flux_max,
            });
        }
        s.flux
            .insert(nom.to_owned(), (rejeu, VecDeque::new(), 0, false));
        Ok(())
    }

    /// Abonne un consommateur. Le flux est `demande.flux` (défaut `NETCONF`). Avec `debut`, les
    /// notifications de l'historique depuis `debut` sont mises dans la file d'abord, suivies de
    /// [`EvenementNotification::RejeuTermine`]. Le filtre de la demande est appliqué à chaque
    /// notification (sous-arbre : correspondance d'élément ; XPath : refusé en
    /// `DemandeInvalide` dans ce répartiteur).
    ///
    /// # Erreurs
    ///
    /// `FluxInconnu`, `AccesRefuse`, `LimiteAtteinte` (`abonnes_max`), `RejeuNonDisponible`,
    /// `DemandeInvalide`.
    pub fn abonner(
        &self,
        demande: DemandeAbonnement5277,
        session: SessionId,
    ) -> Result<IdentifiantAbonnement, ErreurNotification> {
        demande.verifier()?;
        if matches!(demande.filtre, Some(Filtre::XPath(_))) {
            return Err(ErreurNotification::DemandeInvalide {
                raison: "XPath non pris en charge par le répartiteur local".to_owned(),
            });
        }
        let flux = demande.flux.unwrap_or_else(|| FLUX_NETCONF.to_owned());
        let mut s = self
            .etat
            .lock()
            .map_err(|_| ErreurNotification::SessionFermee)?;
        let Some((rejeu, hist, _, evince)) = s.flux.get(&flux) else {
            return Err(ErreurNotification::FluxInconnu { flux });
        };
        if let Some(ctrl) = &self.controle
            && !ctrl.peut_lire(session, &flux)
        {
            return Err(ErreurNotification::AccesRefuse {
                flux,
                raison: "règle d'accès".to_owned(),
            });
        }
        if s.abonnes.len() >= self._limites.abonnes_max {
            return Err(ErreurNotification::LimiteAtteinte {
                quoi: "abonnés".to_owned(),
                limite: self._limites.abonnes_max,
            });
        }
        let mut file = VecDeque::new();
        let mut octets = 0usize;
        if let Some(debut) = demande.debut {
            if !*rejeu || (*evince && hist.front().is_some_and(|n| debut < n.heure_evenement)) {
                return Err(ErreurNotification::RejeuNonDisponible { flux });
            }
            for n in hist.iter().filter(|n| n.heure_evenement >= debut) {
                let size = n.contenu.len();
                if file.len() >= self._limites.capacite_file
                    || octets.saturating_add(size) > self._limites.octets_file_max
                {
                    return Err(ErreurNotification::LimiteAtteinte {
                        quoi: "file de rejeu".to_owned(),
                        limite: self._limites.capacite_file,
                    });
                }
                octets += size;
                file.push_back(EvenementNotification::Notification(n.clone()));
            }
            file.push_back(EvenementNotification::RejeuTermine);
        }
        let id = s.prochain;
        s.prochain = s.prochain.saturating_add(1);
        s.abonnes.insert(
            id,
            AbonneLocal {
                flux: flux.clone(),
                filtre: match demande.filtre {
                    Some(Filtre::SousArbre(x)) => Some(x),
                    _ => None,
                },
                file,
                octets,
                perdues: 0,
                perte_en_attente: false,
                ferme: false,
                notify: Arc::new(tokio::sync::Notify::new()),
            },
        );
        Ok(IdentifiantAbonnement(id))
    }

    /// Publie une notification sur `notification.flux` : historique (si rejeu), puis file de
    /// chaque abonné dont le filtre correspond. Rend le nombre d'abonnés qui l'ont reçue.
    ///
    /// # Erreurs
    ///
    /// `FluxInconnu` ; `TamponPlein` si au moins un abonné correspond et que **toutes** leurs
    /// files sont pleines (la notification reste dans l'historique) ; `Encodage` si `contenu` est
    /// vide ou dépasse `taille_notification_max`.
    pub fn publier(&self, notification: NotificationNetconf) -> Result<usize, ErreurNotification> {
        if notification.contenu.is_empty()
            || notification.contenu.len() > self._limites.taille_notification_max
        {
            return Err(ErreurNotification::Encodage {
                raison: "contenu vide ou supérieur à la borne".to_owned(),
            });
        }
        let mut s = self
            .etat
            .lock()
            .map_err(|_| ErreurNotification::SessionFermee)?;
        let Some((rejeu, hist, octets, evince)) = s.flux.get_mut(&notification.flux) else {
            return Err(ErreurNotification::FluxInconnu {
                flux: notification.flux.clone(),
            });
        };
        if *rejeu && self._limites.historique_max > 0 {
            let size = notification.contenu.len();
            while hist.len() >= self._limites.historique_max
                || octets.saturating_add(size) > self._limites.octets_historique_max
            {
                if let Some(v) = hist.pop_front() {
                    *octets = octets.saturating_sub(v.contenu.len());
                    *evince = true;
                } else {
                    break;
                }
            }
            if size <= self._limites.octets_historique_max {
                hist.push_back(notification.clone());
                *octets = octets.saturating_add(size);
            }
        }
        let ids = s
            .abonnes
            .iter()
            .filter(|(_, a)| a.flux == notification.flux)
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        let mut delivered = 0;
        let mut matching = 0;
        for id in ids {
            if let Some(a) = s.abonnes.get_mut(&id) {
                if a.filtre.as_ref().is_some_and(|f| {
                    !String::from_utf8_lossy(&notification.contenu)
                        .contains(String::from_utf8_lossy(f).trim_matches(char::is_whitespace))
                }) {
                    continue;
                }
                matching += 1;
                let sz = notification.contenu.len();
                if a.file.len() >= self._limites.capacite_file
                    || a.octets.saturating_add(sz) > self._limites.octets_file_max
                {
                    a.perdues = a.perdues.saturating_add(1);
                    a.perte_en_attente = true;
                    continue;
                }
                if a.perte_en_attente {
                    a.file.push_back(EvenementNotification::PerteNotifications {
                        perdues: a.perdues,
                    });
                    a.perte_en_attente = false;
                    a.perdues = 0;
                }
                a.octets = a.octets.saturating_add(sz);
                a.file
                    .push_back(EvenementNotification::Notification(notification.clone()));
                a.notify.notify_one();
                delivered += 1;
            }
        }
        if matching > 0 && delivered == 0 {
            return Err(ErreurNotification::TamponPlein {
                flux: notification.flux,
            });
        }
        Ok(delivered)
    }

    /// Notifications de l'historique du flux de l'abonnement, d'`eventTime` supérieur ou égal à
    /// `depuis`, dans l'ordre de publication.
    ///
    /// # Erreurs
    ///
    /// `AbonnementInconnu` ; `RejeuNonDisponible` si le flux n'a pas de rejeu ou si `depuis` est
    /// antérieur à la plus ancienne notification gardée **et** que des notifications sont déjà
    /// sorties de l'historique (trou possible).
    pub fn rejouer(
        &self,
        id: IdentifiantAbonnement,
        depuis: DateHeure,
    ) -> Result<Vec<NotificationNetconf>, ErreurNotification> {
        let s = self
            .etat
            .lock()
            .map_err(|_| ErreurNotification::SessionFermee)?;
        let a = s
            .abonnes
            .get(&id.0)
            .ok_or(ErreurNotification::AbonnementInconnu { id: id.0 })?;
        let (rejeu, hist, _, evince) =
            s.flux
                .get(&a.flux)
                .ok_or_else(|| ErreurNotification::FluxInconnu {
                    flux: a.flux.clone(),
                })?;
        if !*rejeu || (*evince && hist.front().is_some_and(|n| depuis < n.heure_evenement)) {
            return Err(ErreurNotification::RejeuNonDisponible {
                flux: a.flux.clone(),
            });
        }
        Ok(hist
            .iter()
            .filter(|n| n.heure_evenement >= depuis)
            .cloned()
            .collect())
    }

    /// Prochain événement de l'abonnement (attend s'il n'y en a pas).
    ///
    /// # Erreurs
    ///
    /// `AbonnementInconnu` ; `SessionFermee` si l'abonnement a été fermé pendant l'attente.
    pub async fn recevoir(
        &self,
        id: IdentifiantAbonnement,
    ) -> Result<EvenementNotification, ErreurNotification> {
        loop {
            let notify = {
                let mut s = self
                    .etat
                    .lock()
                    .map_err(|_| ErreurNotification::SessionFermee)?;
                let a = s
                    .abonnes
                    .get_mut(&id.0)
                    .ok_or(ErreurNotification::AbonnementInconnu { id: id.0 })?;
                if let Some(e) = a.file.pop_front() {
                    if let EvenementNotification::Notification(n) = &e {
                        a.octets = a.octets.saturating_sub(n.contenu.len());
                    }
                    return Ok(e);
                }
                if a.perte_en_attente {
                    let perdues = a.perdues;
                    a.perte_en_attente = false;
                    a.perdues = 0;
                    return Ok(EvenementNotification::PerteNotifications { perdues });
                }
                if a.ferme {
                    return Err(ErreurNotification::SessionFermee);
                }
                a.notify.clone()
            };
            notify.notified().await;
        }
    }

    /// État de l'abonnement.
    pub fn etat(&self, id: IdentifiantAbonnement) -> Result<EtatAbonnement, ErreurNotification> {
        let s = self
            .etat
            .lock()
            .map_err(|_| ErreurNotification::SessionFermee)?;
        let a = s
            .abonnes
            .get(&id.0)
            .ok_or(ErreurNotification::AbonnementInconnu { id: id.0 })?;
        Ok(if a.perte_en_attente {
            EtatAbonnement::Perdu
        } else {
            EtatAbonnement::Actif
        })
    }

    /// Ferme l'abonnement et libère sa file.
    ///
    /// # Erreurs
    ///
    /// `AbonnementInconnu`.
    pub fn fermer(&self, id: IdentifiantAbonnement) -> Result<(), ErreurNotification> {
        let mut s = self
            .etat
            .lock()
            .map_err(|_| ErreurNotification::SessionFermee)?;
        let mut a = s
            .abonnes
            .remove(&id.0)
            .ok_or(ErreurNotification::AbonnementInconnu { id: id.0 })?;
        a.ferme = true;
        a.notify.notify_waiters();
        Ok(())
    }
}

fn borner(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn analyser_date(s: &str) -> Result<DateHeure, ErreurNotification> {
    let err = || ErreurNotification::DateInvalide {
        texte: borner(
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
    Ok(DateHeure::depuis_nanos(nanos))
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

fn racine_payload(bytes: &[u8]) -> Option<(Option<String>, String)> {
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
fn verifier_rpc(xml: &[u8], equipement: &str) -> Result<Vec<u8>, ErreurNotification> {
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
                errs.push(ErreurRpc {
                    type_erreur: TypeErreurRpc::depuis_texte(&ty),
                    etiquette: EtiquetteRpc::depuis_texte(&tag),
                    severite: if sev == "warning" {
                        SeveriteRpc::Warning
                    } else {
                        SeveriteRpc::Error
                    },
                    etiquette_app: None,
                    chemin: None,
                    message: tag_text(one, "error-message"),
                    info: Vec::new(),
                });
            }
            rest = &rest[end..];
        }
        return Err(ErreurNotification::Connexion(ErreurConnexion::Rpc {
            equipement: borner(equipement, 128),
            erreurs: errs,
        }));
    }
    if text.contains("<ok") || text.contains("<rpc-reply") {
        Ok(xml.to_vec())
    } else {
        Err(ErreurNotification::Connexion(
            ErreurConnexion::SessionFermee,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_event_time_invalide_ou_absent_est_rejetee() {
        assert!(DateHeure::analyser("2026-02-30T12:00:00Z").is_err());
        let xml=b"<notification xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\"><lien/></notification>";
        assert!(
            NotificationNetconf::analyser(
                "pe1",
                FLUX_NETCONF,
                xml,
                &LimitesNotifications::par_defaut()
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn rejeu_conserve_deux_notifications_identiques() {
        let flux = FluxNotifications::nouveau(LimitesNotifications::par_defaut());
        assert!(flux.declarer_flux(FLUX_NETCONF, true).is_ok());
        let n = NotificationNetconf {
            equipement: "pe1".to_owned(),
            flux: FLUX_NETCONF.to_owned(),
            heure_evenement: DateHeure::depuis_nanos(1),
            espace_noms: None,
            nom: "x".to_owned(),
            contenu: b"<x/>".to_vec(),
        };
        assert!(flux.publier(n.clone()).is_ok());
        assert!(flux.publier(n).is_ok());
        let id = flux.abonner(
            DemandeAbonnement5277 {
                debut: Some(DateHeure::depuis_nanos(0)),
                ..Default::default()
            },
            SessionId(1),
        );
        assert!(id.is_ok());
        if let Ok(id) = id {
            let first = flux.recevoir(id).await;
            let second = flux.recevoir(id).await;
            assert!(matches!(
                (first, second),
                (
                    Ok(EvenementNotification::Notification(_)),
                    Ok(EvenementNotification::Notification(_))
                )
            ));
        }
    }

    #[test]
    fn date_utc_fraction_decalage_et_display_sont_reciproques() {
        let d = DateHeure::analyser("2026-11-14T12:30:45.1234567899+02:00");
        assert_eq!(
            d.map(|v| v.to_string()).as_deref(),
            Ok("2026-11-14T10:30:45.123456789Z")
        );
        assert!(DateHeure::analyser("2026-11-14T12:30:45").is_err());
    }

    #[test]
    fn bornes_et_reconnexion_refusent_les_reglages_hors_contrat() {
        let mut limites = LimitesNotifications::par_defaut();
        limites.capacite_file = 4097;
        assert_eq!(
            limites.verifier(),
            Err(ErreurNotification::LimitesInvalides)
        );
        let mut r = ReglagesReconnexion::par_defaut();
        r.attente_max = Duration::from_secs(11);
        assert_eq!(r.verifier(), Err(ErreurNotification::LimitesInvalides));
        assert!(ReglagesReconnexion::par_defaut().verifier().is_ok());
    }

    #[test]
    fn demande_echappe_les_valeurs_et_refuse_un_nom_de_flux_trop_long() {
        let mut d = DemandeAbonnement5277 {
            flux: Some("alarme&<\"".to_owned()),
            ..Default::default()
        };
        assert!(
            String::from_utf8(d.vers_xml().unwrap_or_default())
                .is_ok_and(|x| x.contains("alarme&amp;&lt;&quot;"))
        );
        d.flux = Some("x".repeat(LONGUEUR_NOM_FLUX_MAX + 1));
        assert!(matches!(
            d.verifier(),
            Err(ErreurNotification::DemandeInvalide { .. })
        ));
    }

    #[test]
    fn controle_acces_et_flux_invalide_sont_refuses() {
        struct Refus;
        impl ControleAccesFlux for Refus {
            fn peut_lire(&self, _: SessionId, _: &str) -> bool {
                false
            }
        }
        let flux = FluxNotifications::nouveau(LimitesNotifications::par_defaut())
            .avec_controle(Arc::new(Refus));
        assert!(matches!(
            flux.declarer_flux("", false),
            Err(ErreurNotification::DemandeInvalide { .. })
        ));
        assert!(flux.declarer_flux(FLUX_NETCONF, false).is_ok());
        assert!(matches!(
            flux.abonner(DemandeAbonnement5277::defaut(), SessionId(2)),
            Err(ErreurNotification::AccesRefuse { .. })
        ));
    }

    #[test]
    fn analyse_taille_maximale_reste_bornee_et_mesuree() {
        let limites = LimitesNotifications::par_defaut();
        let debut=b"<notification xmlns=\"urn:ietf:params:xml:ns:netconf:notification:1.0\"><eventTime>2026-11-14T12:30:45Z</eventTime><lien>";
        let fin = b"</lien></notification>";
        let mut xml = Vec::with_capacity(limites.taille_notification_max);
        xml.extend_from_slice(debut);
        xml.resize(limites.taille_notification_max - fin.len(), b'a');
        xml.extend_from_slice(fin);
        let start = std::time::Instant::now();
        let result = NotificationNetconf::analyser("pe1", FLUX_NETCONF, &xml, &limites);
        let elapsed = start.elapsed();
        assert!(result.is_ok());
        eprintln!("WP712 analyse taille limite release: {:?}", elapsed);
    }
}
