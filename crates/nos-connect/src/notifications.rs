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

use std::fmt;
use std::future::Future;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::erreurs::{ErreurConnexion, ErreurNotification};
use crate::netconf_client::{Capacites, Filtre};
use crate::netconf_transport::TransportNetconf;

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
    pub fn analyser(_texte: &str) -> Result<DateHeure, ErreurNotification> {
        unimplemented!("WP712")
    }

    /// Heure courante de l'horloge système (UTC).
    ///
    /// ```no_run
    /// let _maintenant = nos_connect::notifications::DateHeure::maintenant();
    /// ```
    pub fn maintenant() -> DateHeure {
        unimplemented!("WP712")
    }
}

impl fmt::Display for DateHeure {
    /// Texte RFC 3339 en UTC (`Z`), réciproque de [`DateHeure::analyser`] à la nanoseconde près.
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        unimplemented!("WP712")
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
    pub fn depuis_capacites(_capacites: &Capacites) -> CapacitesNotification {
        unimplemented!("WP712")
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
        unimplemented!("WP712")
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
        unimplemented!("WP712")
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
        unimplemented!("WP712")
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
        _equipement: &str,
        _flux: &str,
        _octets: &[u8],
        _limites: &LimitesNotifications,
    ) -> Result<NotificationNetconf, ErreurNotification> {
        unimplemented!("WP712")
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
        unimplemented!("WP712")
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
    _limites: LimitesNotifications,
    _capacites: CapacitesNotification,
    _nom: String,
}

impl fmt::Debug for SessionNotifications {
    /// Nom et capacités seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionNotifications")
            .field("nom", &self._nom)
            .field("capacites", &self._capacites)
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
        _transport: TransportNetconf<F>,
        _limites: LimitesNotifications,
    ) -> Result<SessionNotifications, ErreurNotification>
    where
        F: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        unimplemented!("WP712")
    }

    /// Nom de l'équipement (celui du transport).
    pub fn nom(&self) -> &str {
        &self._nom
    }

    /// Capacités de notification annoncées.
    pub fn capacites(&self) -> CapacitesNotification {
        self._capacites
    }

    /// Lit `/netconf/streams` par `<get>` (RFC 5277 §3.2.4). Au plus `flux_max` flux gardés ;
    /// au-delà : [`ErreurNotification::LimiteAtteinte`].
    pub async fn flux_disponibles(&mut self) -> Result<Vec<DescriptionFlux>, ErreurNotification> {
        unimplemented!("WP712")
    }

    /// Envoie `<create-subscription>` puis, sur `<ok/>`, démarre la lecture en tâche de fond.
    ///
    /// Avant tout envoi : [`DemandeAbonnement5277::verifier`]. Si `debut` est donné et que le
    /// flux n'annonce pas le rejeu (lu par [`SessionNotifications::flux_disponibles`] quand il ne
    /// l'a pas déjà été) : [`ErreurNotification::RejeuNonDisponible`], rien n'est envoyé. Un refus
    /// de l'équipement est rendu en [`ErreurNotification::Connexion`] (`Rpc`).
    pub async fn abonner(
        self,
        _demande: DemandeAbonnement5277,
    ) -> Result<SessionAbonnee, ErreurNotification> {
        unimplemented!("WP712")
    }

    /// Démarre la lecture **sans** `<create-subscription>` : sert aux abonnements dynamiques
    /// RFC 8639 (`abonnements`), qui s'établissent par RPC sur la session. Exige `:interleave`
    /// sinon [`ErreurNotification::CapaciteAbsente`].
    pub fn demarrer_lecture(self) -> Result<SessionAbonnee, ErreurNotification> {
        unimplemented!("WP712")
    }

    /// `<close-session>` puis fermeture du transport.
    pub async fn fermer(self) -> Result<(), ErreurNotification> {
        unimplemented!("WP712")
    }
}

/// Session dédiée en cours de lecture : une tâche de fond lit le transport sans jamais attendre
/// le consommateur et range les événements dans une file bornée
/// (`LimitesNotifications::capacite_file`).
///
/// `Send`, pas `Sync` : un seul consommateur par session (le répartiteur [`FluxNotifications`]
/// sert à en avoir plusieurs). Abandonner la valeur ferme la session (sans `<close-session>`).
pub struct SessionAbonnee {
    _nom: String,
    _capacites: CapacitesNotification,
}

impl fmt::Debug for SessionAbonnee {
    /// Nom et capacités seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionAbonnee")
            .field("nom", &self._nom)
            .field("capacites", &self._capacites)
            .finish_non_exhaustive()
    }
}

impl SessionAbonnee {
    /// Nom de l'équipement.
    pub fn nom(&self) -> &str {
        &self._nom
    }

    /// Capacités de notification annoncées.
    pub fn capacites(&self) -> CapacitesNotification {
        self._capacites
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
        _limite_octets: usize,
    ) -> Result<Vec<u8>, ErreurNotification> {
        unimplemented!("WP712")
    }

    /// Prochain événement, dans l'ordre d'arrivée. `None` quand la session est finie et que tous
    /// les événements ont été lus (le dernier est alors `FinNotifications` ou `FluxInterrompu`).
    pub async fn recevoir(&mut self) -> Option<EvenementNotification> {
        unimplemented!("WP712")
    }

    /// Envoie une RPC sur la session abonnée (`contenu` : l'intérieur de `<rpc>`) et rend
    /// l'intérieur de `<rpc-reply>`. Les notifications qui arrivent pendant l'attente vont dans
    /// la file, dans l'ordre (`RFC5277-6.1-MUST-1` avec `:interleave`). Sans `:interleave`, la RPC
    /// part quand même et le refus `resource-denied` de l'équipement est rendu
    /// (`RFC5277-1.3-MUST-2`) ; la session reste abonnée.
    pub async fn rpc(&mut self, _contenu: &[u8]) -> Result<Vec<u8>, ErreurNotification> {
        unimplemented!("WP712")
    }

    /// Nombre total de notifications perdues par débordement de la file depuis l'ouverture.
    pub fn perdues(&self) -> u64 {
        unimplemented!("WP712")
    }

    /// `<close-session>` (toujours permis, même abonné : `RFC5277-1.3-MUST-1`), attente de
    /// `<ok/>` au plus `DelaisTransport::reponse`, puis fermeture du transport.
    pub async fn fermer(self) -> Result<(), ErreurNotification> {
        unimplemented!("WP712")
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
        unimplemented!("WP712")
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
    _nom: String,
}

impl fmt::Debug for RecepteurDurable {
    /// Nom seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecepteurDurable")
            .field("nom", &self._nom)
            .finish_non_exhaustive()
    }
}

impl RecepteurDurable {
    /// Ouvre la première session, s'abonne, et démarre la tâche de fond. Une erreur de la
    /// **première** ouverture est rendue (pas de reconnexion silencieuse au départ).
    pub async fn demarrer<O: OuvreurSession>(
        _ouvreur: O,
        _demande: DemandeAbonnement5277,
        _reconnexion: ReglagesReconnexion,
        _limites: LimitesNotifications,
    ) -> Result<RecepteurDurable, ErreurNotification> {
        unimplemented!("WP712")
    }

    /// Prochain événement (même règle que [`SessionAbonnee::recevoir`]).
    pub async fn recevoir(&mut self) -> Option<EvenementNotification> {
        unimplemented!("WP712")
    }

    /// Instant de la dernière notification remise, point de reprise du rejeu.
    pub fn dernier_evenement(&self) -> Option<DateHeure> {
        unimplemented!("WP712")
    }

    /// Arrête la tâche de fond et ferme la session (`<close-session>`).
    pub async fn arreter(self) -> Result<(), ErreurNotification> {
        unimplemented!("WP712")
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
        FluxNotifications { _limites: limites }
    }

    /// Installe un contrôle d'accès (appelé avant toute publication).
    pub fn avec_controle(
        self,
        _controle: std::sync::Arc<dyn ControleAccesFlux>,
    ) -> FluxNotifications {
        unimplemented!("WP712")
    }

    /// Déclare un flux ; `rejeu` : garder un historique (`historique_max`). Redéclarer un flux
    /// existant est sans effet.
    ///
    /// # Erreurs
    ///
    /// [`ErreurNotification::DemandeInvalide`] (nom vide ou trop long),
    /// [`ErreurNotification::LimiteAtteinte`] (`flux_max`).
    pub fn declarer_flux(&self, _nom: &str, _rejeu: bool) -> Result<(), ErreurNotification> {
        unimplemented!("WP712")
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
        _demande: DemandeAbonnement5277,
        _session: SessionId,
    ) -> Result<IdentifiantAbonnement, ErreurNotification> {
        unimplemented!("WP712")
    }

    /// Publie une notification sur `notification.flux` : historique (si rejeu), puis file de
    /// chaque abonné dont le filtre correspond. Rend le nombre d'abonnés qui l'ont reçue.
    ///
    /// # Erreurs
    ///
    /// `FluxInconnu` ; `TamponPlein` si au moins un abonné correspond et que **toutes** leurs
    /// files sont pleines (la notification reste dans l'historique) ; `Encodage` si `contenu` est
    /// vide ou dépasse `taille_notification_max`.
    pub fn publier(&self, _notification: NotificationNetconf) -> Result<usize, ErreurNotification> {
        unimplemented!("WP712")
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
        _id: IdentifiantAbonnement,
        _depuis: DateHeure,
    ) -> Result<Vec<NotificationNetconf>, ErreurNotification> {
        unimplemented!("WP712")
    }

    /// Prochain événement de l'abonnement (attend s'il n'y en a pas).
    ///
    /// # Erreurs
    ///
    /// `AbonnementInconnu` ; `SessionFermee` si l'abonnement a été fermé pendant l'attente.
    pub async fn recevoir(
        &self,
        _id: IdentifiantAbonnement,
    ) -> Result<EvenementNotification, ErreurNotification> {
        unimplemented!("WP712")
    }

    /// État de l'abonnement.
    pub fn etat(&self, _id: IdentifiantAbonnement) -> Result<EtatAbonnement, ErreurNotification> {
        unimplemented!("WP712")
    }

    /// Ferme l'abonnement et libère sa file.
    ///
    /// # Erreurs
    ///
    /// `AbonnementInconnu`.
    pub fn fermer(&self, _id: IdentifiantAbonnement) -> Result<(), ErreurNotification> {
        unimplemented!("WP712")
    }
}
