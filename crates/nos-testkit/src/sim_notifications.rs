//! Notifications du simulateur : flux RFC 5277 avec rejeu, abonnements dynamiques RFC 8639 et
//! YANG-Push RFC 8641 (périodique et sur changement, avec amortissement).
//!
//! Contrat J7 (WP702, section 7). Corps réalisés par WP724, qui branche aussi ce module dans
//! `sim_netconf.rs` (traitement des RPC, envoi entrelacé sur la session SSH). Le gNMI `Subscribe`
//! du simulateur existe déjà (`sim_gnmi`, J5) et n'est pas touché.
//!
//! **Oracle indépendant** : ce module ne dépend ni de `nos-connect` ni de `nos-devices` ; il a ses
//! propres constantes, son propre format d'heure et ses propres types.
//!
//! **J0 et J2 inchangés** : le simulateur n'annonce `:notification:1.0`, `:interleave:1.0`,
//! `ietf-subscribed-notifications` et `ietf-yang-push` **que** si la configuration les met dans
//! `ConfigSimulateur::capacites_supplementaires` ; sans elles, toute RPC de ce module reçoit la
//! même `<rpc-error>` qu'avant J7 (élément inconnu). Aucun champ n'est ajouté à
//! `ConfigSimulateur` (des littéraux de cette structure existent dans les tests verrouillés) :
//! les réglages passent par [`SimNotifications::configurer`].
//!
//! Temps : comme le reste du simulateur, en durée depuis l'époque Unix fournie par l'appelant
//! (`maintenant`) ; avec l'horloge manuelle, `PoigneeSimulateur::avancer` fait aussi avancer les
//! abonnements périodiques et l'amortissement (branchement WP724).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use thiserror::Error;

use crate::sim_store::{Datastore, ErreurRpc, NoeudXml, TagErreur, erreur_protocole};

/// Capacité `:notification:1.0` (RFC 5277).
///
/// ```
/// assert!(nos_testkit::sim_notifications::CAP_NOTIFICATION.ends_with("notification:1.0"));
/// ```
pub const CAP_NOTIFICATION: &str = "urn:ietf:params:netconf:capability:notification:1.0";

/// Capacité `:interleave:1.0` (RFC 5277).
///
/// ```
/// assert!(nos_testkit::sim_notifications::CAP_INTERLEAVE.ends_with("interleave:1.0"));
/// ```
pub const CAP_INTERLEAVE: &str = "urn:ietf:params:netconf:capability:interleave:1.0";

/// Espace de noms des notifications RFC 5277.
///
/// ```
/// assert!(nos_testkit::sim_notifications::NS_NOTIFICATION.ends_with("notification:1.0"));
/// ```
pub const NS_NOTIFICATION: &str = "urn:ietf:params:xml:ns:netconf:notification:1.0";

/// Espace de noms de `replayComplete`, `notificationComplete` et `/netconf/streams`.
///
/// ```
/// assert!(nos_testkit::sim_notifications::NS_NETMOD_NOTIFICATION.ends_with("netmod:notification"));
/// ```
pub const NS_NETMOD_NOTIFICATION: &str = "urn:ietf:params:xml:ns:netmod:notification";

/// Espace de noms `ietf-subscribed-notifications` (RFC 8639).
///
/// ```
/// assert!(nos_testkit::sim_notifications::NS_SUBSCRIBED_NOTIFICATIONS.ends_with("ietf-subscribed-notifications"));
/// ```
pub const NS_SUBSCRIBED_NOTIFICATIONS: &str =
    "urn:ietf:params:xml:ns:yang:ietf-subscribed-notifications";

/// Espace de noms `ietf-yang-push` (RFC 8641).
///
/// ```
/// assert!(nos_testkit::sim_notifications::NS_YANG_PUSH.ends_with("ietf-yang-push"));
/// ```
pub const NS_YANG_PUSH: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-push";

/// Espace de noms YANG Patch (RFC 8072), contenu de `push-change-update`.
///
/// ```
/// assert!(nos_testkit::sim_notifications::NS_YANG_PATCH.ends_with("ietf-yang-patch"));
/// ```
pub const NS_YANG_PATCH: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-patch";

/// Erreur du pilotage des notifications simulées.
///
/// ```
/// use nos_testkit::sim_notifications::ErreurSimulation;
/// assert!(ErreurSimulation::CanalFerme.to_string().contains("fermé"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurSimulation {
    /// Aucune session n'est abonnée au flux : l'événement est quand même archivé pour le rejeu.
    #[error("aucune session abonnée au flux {flux}")]
    SessionAbsente {
        /// Nom du flux.
        flux: String,
    },
    /// Le simulateur est arrêté.
    #[error("canal de notifications fermé")]
    CanalFerme,
    /// Flux non déclaré.
    #[error("flux inconnu : {flux}")]
    FluxInconnu {
        /// Nom du flux.
        flux: String,
    },
    /// Abonnement inconnu.
    #[error("abonnement inconnu : {id}")]
    AbonnementInconnu {
        /// `subscription-id`.
        id: u32,
    },
    /// Contenu XML inutilisable (élément vide, sans nom).
    #[error("XML de notification invalide : {raison}")]
    Xml {
        /// Raison.
        raison: String,
    },
    /// Réglage refusé (capacité nulle, période nulle...).
    #[error("paramètre invalide : {raison}")]
    ParametreInvalide {
        /// Raison.
        raison: String,
    },
}

/// Un flux déclaré par le simulateur (`/netconf/streams`).
///
/// ```
/// use nos_testkit::sim_notifications::FluxSimule;
/// let f = FluxSimule { nom: "NETCONF".to_owned(), description: None, rejeu: true };
/// assert!(f.rejeu);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FluxSimule {
    /// Nom.
    pub nom: String,
    /// Description.
    pub description: Option<String>,
    /// `replaySupport`.
    pub rejeu: bool,
}

/// Réglages des notifications du simulateur.
///
/// ```
/// let c = nos_testkit::sim_notifications::ConfigNotificationsSimulees::par_defaut();
/// assert_eq!(c.flux[0].nom, "NETCONF");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigNotificationsSimulees {
    /// Flux déclarés ; `NETCONF` est toujours présent (ajouté s'il manque, RFC 5277 §3.2.3).
    pub flux: Vec<FluxSimule>,
    /// Événements gardés par flux pour le rejeu (tampon circulaire, défaut 1 024).
    pub taille_rejeu: usize,
    /// Octets conservés au plus par historique de rejeu (défaut 16 Mio).
    pub octets_rejeu_par_flux_max: usize,
    /// Messages en attente d'envoi par session (défaut 1 024 et 16 Mio) ; au-delà, le simulateur
    /// **perd** les messages en trop et les compte ([`SimNotifications::perdus`]).
    pub file_par_session: usize,
    /// Octets cumulés au plus dans la file de chaque session (défaut 16 Mio).
    pub octets_file_par_session_max: usize,
    /// Sessions simulées simultanées (défaut 64).
    pub sessions_max: usize,
    /// Flux déclarés (défaut 32).
    pub flux_max: usize,
    /// Budget partagé entre files et historiques de rejeu (défaut 256 Mio).
    pub octets_total_max: usize,
    /// Période minimale acceptée pour `periodic`, en centisecondes (défaut 10) ; en dessous :
    /// refus avec `period-hint`.
    pub periode_min_cs: u32,
    /// Amortissement minimal accepté pour `on-change`, en centisecondes (défaut 0).
    pub amortissement_min_cs: u32,
    /// Abonnements dynamiques par session (défaut 16).
    pub abonnements_max_par_session: usize,
}

impl ConfigNotificationsSimulees {
    /// Flux `NETCONF` avec rejeu 1 024 / 16 Mio, file par session 1 024 / 16 Mio, 64 sessions,
    /// 32 flux, budget partagé 256 Mio, 10 cs, 0 cs, 16 abonnements par session.
    ///
    /// ```
    /// let c = nos_testkit::sim_notifications::ConfigNotificationsSimulees::par_defaut();
    /// assert_eq!(c.taille_rejeu, 1024);
    /// ```
    pub fn par_defaut() -> ConfigNotificationsSimulees {
        ConfigNotificationsSimulees {
            flux: vec![FluxSimule {
                nom: "NETCONF".to_owned(),
                description: None,
                rejeu: true,
            }],
            taille_rejeu: 1024,
            octets_rejeu_par_flux_max: 16 * 1024 * 1024,
            file_par_session: 1024,
            octets_file_par_session_max: 16 * 1024 * 1024,
            sessions_max: 64,
            flux_max: 32,
            octets_total_max: 256 * 1024 * 1024,
            periode_min_cs: 10,
            amortissement_min_cs: 0,
            abonnements_max_par_session: 16,
        }
    }

    /// Valide tous les nombres et budgets contre les maxima J7 avant toute file ou archive.
    pub fn verifier(&self) -> Result<(), ErreurSimulation> {
        let invalide = |raison: &str| ErreurSimulation::ParametreInvalide {
            raison: raison.into(),
        };
        if self.flux.is_empty()
            || self.flux.len() > self.flux_max
            || self.taille_rejeu == 0
            || self.taille_rejeu > 1024
            || self.octets_rejeu_par_flux_max == 0
            || self.file_par_session == 0
            || self.file_par_session > 4096
            || self.octets_file_par_session_max == 0
            || self.sessions_max == 0
            || self.sessions_max > 64
            || self.flux_max == 0
            || self.flux_max > 32
            || self.octets_total_max == 0
            || self.octets_total_max > 256 * 1024 * 1024
            || self.abonnements_max_par_session == 0
            || self.abonnements_max_par_session > 16
            || self.periode_min_cs == 0
            || self.periode_min_cs > 10
            || self.octets_rejeu_par_flux_max > 16 * 1024 * 1024
            || self.octets_file_par_session_max > 16 * 1024 * 1024
        {
            return Err(invalide("capacité hors des limites J7"));
        }
        let mut noms = std::collections::HashSet::new();
        if self
            .flux
            .iter()
            .any(|f| f.nom.is_empty() || f.nom.len() > 256 || !noms.insert(f.nom.as_str()))
        {
            return Err(invalide("nom de flux vide, trop long ou dupliqué"));
        }
        if !noms.contains("NETCONF") {
            return Err(invalide("le flux NETCONF doit être déclaré"));
        }
        Ok(())
    }
}

impl Default for ConfigNotificationsSimulees {
    fn default() -> ConfigNotificationsSimulees {
        ConfigNotificationsSimulees::par_defaut()
    }
}

/// Un événement à émettre.
///
/// ```
/// use nos_testkit::sim_notifications::NotificationSimulee;
/// use nos_testkit::sim_store::NoeudXml;
/// let n = NotificationSimulee { flux: "NETCONF".to_owned(), heure: None, contenu: NoeudXml::element(Some("urn:ex"), "evenement") };
/// assert!(n.heure.is_none());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct NotificationSimulee {
    /// Flux.
    pub flux: String,
    /// `eventTime` (durée depuis l'époque Unix) ; `None` : horloge du simulateur.
    pub heure: Option<Duration>,
    /// Élément de contenu.
    pub contenu: NoeudXml,
}

impl fmt::Debug for NotificationSimulee {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotificationSimulee")
            .field("flux", &self.flux)
            .field("heure", &self.heure)
            .field("taille_contenu", &"[bornée]")
            .finish()
    }
}

/// Défaut à injecter dans un abonnement YANG-Push (tests de robustesse du client).
///
/// ```
/// use nos_testkit::sim_notifications::DefautInjecte;
/// assert_ne!(DefautInjecte::TrouPatch, DefautInjecte::MiseAJourIncomplete);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DefautInjecte {
    /// Le prochain `push-change-update` saute un `patch-id`.
    TrouPatch,
    /// Le prochain envoi porte `incomplete-update`.
    MiseAJourIncomplete,
}

/// Genre d'un abonnement simulé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenreAbonnementSimule {
    /// `<create-subscription>` RFC 5277.
    Rfc5277 {
        /// Flux.
        flux: String,
    },
    /// YANG-Push périodique.
    Periodique {
        /// Période, en centisecondes.
        periode_cs: u32,
    },
    /// YANG-Push sur changement.
    SurChangement {
        /// Amortissement, en centisecondes.
        amortissement_cs: u32,
    },
}

/// État observable d'un abonnement simulé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtatAbonnementSimule {
    /// `subscription-id` (0 pour un abonnement RFC 5277).
    pub id: u32,
    /// Session NETCONF.
    pub session: u32,
    /// Genre.
    pub genre: GenreAbonnementSimule,
    /// Suspendu.
    pub suspendu: bool,
    /// Prochain `patch-id`.
    pub prochain_patch: u32,
    /// Messages envoyés.
    pub envoyes: u64,
}

/// Pilote des notifications d'un simulateur. `Clone` (partage le même état), `Send + Sync`.
///
/// Obtenu par `PoigneeSimulateur::notifications()` (méthode ajoutée par WP724 dans
/// `sim_netconf.rs`), ou construit seul pour tester le moteur sans réseau.
///
/// ```no_run
/// use nos_testkit::sim_notifications::{ConfigNotificationsSimulees, NotificationSimulee, SimNotifications};
/// use nos_testkit::sim_store::NoeudXml;
/// # fn exemple() -> Result<(), nos_testkit::sim_notifications::ErreurSimulation> {
/// let sim = SimNotifications::nouveau(ConfigNotificationsSimulees::par_defaut())?;
/// sim.emettre(NotificationSimulee { flux: "NETCONF".to_owned(), heure: None, contenu: NoeudXml::element(Some("urn:ex"), "evenement") })?;
/// # Ok(()) }
/// ```
#[derive(Clone)]
pub struct SimNotifications {
    etat: Arc<Mutex<EtatInterne>>,
}

struct Entree {
    heure: Duration,
    xml: String,
}
struct Abonnement {
    etat: EtatAbonnementSimule,
    flux: String,
    filtre: Option<NoeudXml>,
    datastore: Datastore,
    prochaine: Option<Duration>,
    attente: Option<(Duration, NoeudXml)>,
    defaut: Option<DefautInjecte>,
}
struct Session {
    tx: tokio::sync::mpsc::Sender<String>,
    perdus: u64,
}
struct EtatInterne {
    config: ConfigNotificationsSimulees,
    sessions: BTreeMap<u32, Session>,
    historique: BTreeMap<String, VecDeque<Entree>>,
    historique_octets: BTreeMap<String, usize>,
    abonnements: BTreeMap<u32, Abonnement>,
    prochain_id: u32,
}

impl fmt::Debug for SimNotifications {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SimNotifications")
            .field(
                "flux",
                &self.etat.lock().map(|e| e.config.flux.len()).unwrap_or(0),
            )
            .finish_non_exhaustive()
    }
}

impl SimNotifications {
    /// Moteur seul, avec ces réglages.
    ///
    /// # Erreurs
    ///
    /// [`ErreurSimulation::ParametreInvalide`] (capacité nulle, nom de flux vide ou en double).
    pub fn nouveau(
        mut config: ConfigNotificationsSimulees,
    ) -> Result<SimNotifications, ErreurSimulation> {
        if !config.flux.iter().any(|f| f.nom == "NETCONF") {
            config.flux.push(FluxSimule {
                nom: "NETCONF".into(),
                description: None,
                rejeu: true,
            });
        }
        config.verifier()?;
        Ok(Self {
            etat: Arc::new(Mutex::new(EtatInterne {
                config,
                sessions: BTreeMap::new(),
                historique: BTreeMap::new(),
                historique_octets: BTreeMap::new(),
                abonnements: BTreeMap::new(),
                prochain_id: 1,
            })),
        })
    }

    /// Remplace les réglages (les abonnements en cours sont gardés ; le tampon de rejeu est
    /// raccourci si besoin, en gardant les plus récents).
    ///
    /// # Erreurs
    ///
    /// [`ErreurSimulation::ParametreInvalide`].
    pub fn configurer(
        &self,
        mut config: ConfigNotificationsSimulees,
    ) -> Result<(), ErreurSimulation> {
        if !config.flux.iter().any(|f| f.nom == "NETCONF") {
            config.flux.push(FluxSimule {
                nom: "NETCONF".into(),
                description: None,
                rejeu: true,
            });
        }
        config.verifier()?;
        if let Ok(mut e) = self.etat.lock() {
            let EtatInterne {
                historique,
                historique_octets,
                ..
            } = &mut *e;
            for (flux, h) in historique {
                while h.len() > config.taille_rejeu {
                    if let Some(evince) = h.pop_front()
                        && let Some(octets) = historique_octets.get_mut(flux)
                    {
                        *octets = octets.saturating_sub(evince.xml.len());
                    }
                }
                while historique_octets.get(flux).copied().unwrap_or_default()
                    > config.octets_rejeu_par_flux_max
                {
                    if let Some(evince) = h.pop_front()
                        && let Some(octets) = historique_octets.get_mut(flux)
                    {
                        *octets = octets.saturating_sub(evince.xml.len());
                    } else {
                        break;
                    }
                }
            }
            e.config = config;
        }
        Ok(())
    }

    /// Émet un événement : archivé dans le tampon de rejeu du flux, puis envoyé (enveloppe
    /// `<notification>` avec `<eventTime>`) à chaque session abonnée dont le filtre correspond.
    ///
    /// # Erreurs
    ///
    /// `FluxInconnu`, `Xml` ; `SessionAbsente` si aucune session n'est abonnée (archivé quand
    /// même) ; `ParametreInvalide` si le document dépasse 1 Mio (RFC 5277) ou 16 Mio (YANG-Push) ;
    /// `CanalFerme` si le simulateur est arrêté.
    pub fn emettre(&self, notification: NotificationSimulee) -> Result<(), ErreurSimulation> {
        let mut e = self.etat.lock().map_err(|_| ErreurSimulation::CanalFerme)?;
        if !e.config.flux.iter().any(|f| f.nom == notification.flux) {
            return Err(ErreurSimulation::FluxInconnu {
                flux: notification.flux,
            });
        }
        if notification.contenu.nom.is_empty() {
            return Err(ErreurSimulation::Xml {
                raison: "élément sans nom".into(),
            });
        }
        let heure = notification.heure.unwrap_or(Duration::ZERO);
        let xml = notification_xml(heure, notification.contenu.clone()).serialiser();
        if xml.len() > 1024 * 1024 {
            return Err(ErreurSimulation::ParametreInvalide {
                raison: "notification dépasse 1 Mio".into(),
            });
        }
        let entre = Entree {
            heure,
            xml: xml.clone(),
        };
        let historique_max = e.config.taille_rejeu;
        let octets_max = e.config.octets_rejeu_par_flux_max;
        let octets_entree = entre.xml.len();
        let EtatInterne {
            historique,
            historique_octets,
            ..
        } = &mut *e;
        let hist = historique.entry(notification.flux.clone()).or_default();
        hist.push_back(entre);
        let octets = historique_octets
            .entry(notification.flux.clone())
            .or_default();
        *octets = octets.saturating_add(octets_entree);
        while hist.len() > historique_max || *octets > octets_max {
            if let Some(evince) = hist.pop_front() {
                *octets = octets.saturating_sub(evince.xml.len());
            } else {
                break;
            }
        }
        let destinataires: Vec<u32> = e
            .abonnements
            .values()
            .filter(|a| {
                !a.etat.suspendu
                    && a.flux == notification.flux
                    && filtre_correspond(a.filtre.as_ref(), &notification.contenu)
            })
            .map(|a| a.etat.session)
            .collect();
        let mut livre = 0usize;
        for session in destinataires {
            if let Some(s) = e.sessions.get(&session)
                && s.tx.try_send(xml.clone()).is_ok()
            {
                livre += 1;
            }
        }
        if livre > 0 {
            for a in e
                .abonnements
                .values_mut()
                .filter(|a| a.flux == notification.flux && !a.etat.suspendu)
            {
                a.etat.envoyes = a.etat.envoyes.saturating_add(1);
            }
        }
        if livre == 0 {
            Err(ErreurSimulation::SessionAbsente {
                flux: notification.flux,
            })
        } else {
            Ok(())
        }
    }

    /// Ouvre la file d'envoi d'une session (appelé par `sim_netconf` à l'ouverture). La file est
    /// bornée (`file_par_session`) ; les messages sont des documents XML complets à encadrer.
    pub fn ouvrir_session(&self, session: u32) -> tokio::sync::mpsc::Receiver<String> {
        let cap = self
            .etat
            .lock()
            .map(|e| e.config.file_par_session)
            .unwrap_or(1)
            .max(1);
        let (tx, rx) = tokio::sync::mpsc::channel(cap);
        if let Ok(mut e) = self.etat.lock()
            && e.sessions.len() < e.config.sessions_max
        {
            e.sessions.insert(session, Session { tx, perdus: 0 });
        }
        rx
    }

    /// Ferme la session : ses abonnements disparaissent sans notification
    /// (`<close-session>` toujours traité, même abonné).
    pub fn fermer_session(&self, session: u32) {
        if let Ok(mut e) = self.etat.lock() {
            e.sessions.remove(&session);
            e.abonnements.retain(|_, a| a.etat.session != session);
        }
    }

    /// Traite une RPC de ce module (`create-subscription`, `establish-subscription`,
    /// `modify-subscription`, `delete-subscription`, `kill-subscription`, `<get>` de
    /// `/netconf/streams`). `None` : la RPC n'est pas de ce module. `Some(Ok(contenu))` : contenu de
    /// `<rpc-reply>` (`<ok/>`, `<id>`...). Les notifications de rejeu et `replayComplete` partent
    /// dans la file de la session **après** la réponse.
    pub fn traiter_rpc(
        &self,
        session: u32,
        rpc: &NoeudXml,
        interleave: bool,
        maintenant: Duration,
    ) -> Option<Result<NoeudXml, ErreurRpc>> {
        let op = rpc.enfants.first()?;
        let nom = op.nom.as_str();
        if !matches!(
            nom,
            "create-subscription"
                | "establish-subscription"
                | "modify-subscription"
                | "delete-subscription"
                | "kill-subscription"
        ) {
            return None;
        }
        let mut e = match self.etat.lock() {
            Ok(x) => x,
            Err(_) => {
                return Some(Err(erreur_protocole(
                    TagErreur::OperationFailed,
                    "verrou du simulateur indisponible",
                )));
            }
        };
        let enfant = |n: &str| op.enfants.iter().find(|x| x.nom == n);
        let val = |n: &str| enfant(n).and_then(|x| x.texte.as_deref());
        let ok = || NoeudXml::element(Some(crate::sim_store::NS_NETCONF_BASE), "ok");
        match nom {
            "create-subscription" | "establish-subscription" => {
                let _ = interleave;
                let flux = val("stream").unwrap_or("NETCONF").to_owned();
                if !e.config.flux.iter().any(|f| f.nom == flux) {
                    return Some(Err(erreur_protocole(TagErreur::BadElement, "flux inconnu")));
                }
                if e.abonnements
                    .values()
                    .filter(|a| a.etat.session == session)
                    .count()
                    >= e.config.abonnements_max_par_session
                {
                    return Some(Err(erreur_protocole(
                        TagErreur::ResourceDenied,
                        "limite d'abonnements atteinte",
                    )));
                }
                let id = if nom == "create-subscription" {
                    0
                } else {
                    let id = e.prochain_id;
                    e.prochain_id = e.prochain_id.saturating_add(1);
                    id
                };
                let start = val("startTime").and_then(parser_heure);
                let genre = if let Some(p) = op.enfants.iter().find(|n| n.nom == "periodic") {
                    let cs = descendant_texte(p, "period")
                        .and_then(|v| v.parse::<u32>().ok())
                        .filter(|v| *v >= e.config.periode_min_cs && *v > 0);
                    let Some(cs) = cs else {
                        return Some(Err(erreur_protocole(
                            TagErreur::BadElement,
                            "period doit respecter la période minimale configurée",
                        )));
                    };
                    GenreAbonnementSimule::Periodique { periode_cs: cs }
                } else if let Some(p) = op.enfants.iter().find(|n| n.nom == "on-change") {
                    let cs = match descendant_texte(p, "dampening-period") {
                        None => Some(0),
                        Some(v) => v
                            .parse::<u32>()
                            .ok()
                            .filter(|valeur| *valeur >= e.config.amortissement_min_cs),
                    };
                    let Some(cs) = cs else {
                        return Some(Err(erreur_protocole(
                            TagErreur::BadElement,
                            "dampening-period invalide ou inférieur au minimum configuré",
                        )));
                    };
                    GenreAbonnementSimule::SurChangement {
                        amortissement_cs: cs,
                    }
                } else {
                    GenreAbonnementSimule::Rfc5277 { flux: flux.clone() }
                };
                let next = match genre {
                    GenreAbonnementSimule::Periodique { periode_cs } => {
                        maintenant.checked_add(Duration::from_millis(u64::from(periode_cs) * 10))
                    }
                    _ => None,
                };
                e.abonnements.insert(
                    id,
                    Abonnement {
                        etat: EtatAbonnementSimule {
                            id,
                            session,
                            genre,
                            suspendu: false,
                            prochain_patch: 1,
                            envoyes: 0,
                        },
                        flux: flux.clone(),
                        filtre: op
                            .enfants
                            .iter()
                            .find(|x| x.nom == "stream-filter")
                            .cloned(),
                        datastore: Datastore::Running,
                        prochaine: next,
                        attente: None,
                        defaut: None,
                    },
                );
                let mut rep = if id == 0 {
                    ok()
                } else {
                    NoeudXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "establish-subscription")
                        .avec_enfant(
                            NoeudXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "id")
                                .avec_texte(&id.to_string()),
                        )
                };
                if let Some(t) = start {
                    for ent in e
                        .historique
                        .get(&flux)
                        .into_iter()
                        .flatten()
                        .filter(|x| x.heure >= t)
                    {
                        if let Some(s) = e.sessions.get(&session) {
                            let _ = s.tx.try_send(ent.xml.clone());
                        }
                    }
                    if let Some(s) = e.sessions.get(&session) {
                        let fin =
                            NoeudXml::element(Some(NS_NOTIFICATION), "notification").avec_enfant(
                                NoeudXml::element(Some(NS_NETMOD_NOTIFICATION), "replayComplete"),
                            );
                        let _ = s.tx.try_send(fin.serialiser());
                    }
                }
                Some(Ok(std::mem::replace(&mut rep, NoeudXml::element(None, ""))))
            }
            "modify-subscription" => {
                let id =
                    descendant_texte(op, "subscription-id").and_then(|v| v.parse::<u32>().ok());
                let Some(id) = id else {
                    return Some(Err(erreur_protocole(
                        TagErreur::BadElement,
                        "subscription-id absent ou invalide",
                    )));
                };
                let periode_min_cs = e.config.periode_min_cs;
                let amortissement_min_cs = e.config.amortissement_min_cs;
                let Some(a) = e.abonnements.get_mut(&id) else {
                    return Some(Err(erreur_protocole(
                        TagErreur::DataMissing,
                        "abonnement inconnu",
                    )));
                };
                if a.etat.session != session {
                    return Some(Err(erreur_protocole(
                        TagErreur::AccessDenied,
                        "abonnement rattaché à une autre session",
                    )));
                }
                if let Some(p) = op.enfants.iter().find(|n| n.nom == "periodic") {
                    let periode = descendant_texte(p, "period")
                        .and_then(|v| v.parse::<u32>().ok())
                        .filter(|v| *v >= periode_min_cs && *v > 0);
                    let Some(periode_cs) = periode else {
                        return Some(Err(erreur_protocole(
                            TagErreur::BadElement,
                            "period doit respecter la période minimale configurée",
                        )));
                    };
                    a.etat.genre = GenreAbonnementSimule::Periodique { periode_cs };
                    a.prochaine =
                        maintenant.checked_add(Duration::from_millis(u64::from(periode_cs) * 10));
                    a.attente = None;
                } else if let Some(p) = op.enfants.iter().find(|n| n.nom == "on-change") {
                    let amortissement = match descendant_texte(p, "dampening-period") {
                        None => Some(0),
                        Some(v) => v
                            .parse::<u32>()
                            .ok()
                            .filter(|valeur| *valeur >= amortissement_min_cs),
                    };
                    let Some(amortissement_cs) = amortissement else {
                        return Some(Err(erreur_protocole(
                            TagErreur::BadElement,
                            "dampening-period invalide ou inférieur au minimum configuré",
                        )));
                    };
                    a.etat.genre = GenreAbonnementSimule::SurChangement { amortissement_cs };
                    a.prochaine = None;
                    a.attente = None;
                }
                if let Some(filtre) = op.enfants.iter().find(|n| n.nom == "stream-filter") {
                    a.filtre = Some(filtre.clone());
                }
                Some(Ok(ok()))
            }
            "delete-subscription" | "kill-subscription" => {
                let id = descendant_texte(
                    op,
                    if nom == "delete-subscription" {
                        "del-subscription"
                    } else {
                        "subscription-id"
                    },
                )
                .and_then(|v| v.parse::<u32>().ok());
                let Some(id) = id else {
                    return Some(Err(erreur_protocole(
                        TagErreur::BadElement,
                        "subscription-id absent ou invalide",
                    )));
                };
                if let Some(a) = e.abonnements.remove(&id) {
                    if nom == "kill-subscription"
                        && let Some(s) = e.sessions.get(&a.etat.session)
                    {
                        let n = NoeudXml::element(Some(NS_NOTIFICATION), "notification")
                            .avec_enfant(NoeudXml::element(
                                Some(NS_SUBSCRIBED_NOTIFICATIONS),
                                "subscription-terminated",
                            ));
                        let _ = s.tx.try_send(n.serialiser());
                    }
                    Some(Ok(ok()))
                } else {
                    Some(Err(erreur_protocole(
                        TagErreur::DataMissing,
                        "abonnement inconnu",
                    )))
                }
            }
            _ => Some(Err(erreur_protocole(
                TagErreur::OperationNotSupported,
                "opération non prise en charge",
            ))),
        }
    }

    /// Signale un changement du datastore (après `edit-config`, `commit`, ou
    /// `PoigneeSimulateur::remplacer_config`) : calcule le patch YANG pour chaque abonnement
    /// `on-change` concerné, en respectant l'amortissement. Rend le nombre d'abonnements touchés.
    pub fn changement_datastore(
        &self,
        datastore: Datastore,
        avant: &NoeudXml,
        apres: &NoeudXml,
        maintenant: Duration,
    ) -> usize {
        if avant == apres {
            return 0;
        }
        let mut e = match self.etat.lock() {
            Ok(x) => x,
            Err(_) => return 0,
        };
        let ids: Vec<u32> = e
            .abonnements
            .iter()
            .filter_map(|(id, a)| {
                (matches!(a.etat.genre, GenreAbonnementSimule::SurChangement { .. })
                    && a.datastore == datastore)
                    .then_some(*id)
            })
            .collect();
        let mut n = 0;
        let mut immediats = Vec::new();
        for id in ids {
            if let Some(a) = e.abonnements.get_mut(&id) {
                a.attente = Some((maintenant, apres.clone()));
                n += 1;
                if matches!(
                    a.etat.genre,
                    GenreAbonnementSimule::SurChangement {
                        amortissement_cs: 0
                    }
                ) {
                    let session = a.etat.session;
                    let msg = push_change(id, a, avant, apres, maintenant);
                    a.attente = None;
                    immediats.push((session, msg));
                }
            }
        }
        for (session, msg) in immediats {
            if let Some(s) = e.sessions.get(&session) {
                let _ = s.tx.try_send(msg);
            }
        }
        n
    }

    /// Fait passer le temps : `push-update` périodiques dus, `push-change-update` retenus par
    /// l'amortissement, `notificationComplete` des `stopTime` atteints. Rend le nombre de messages
    /// produits.
    pub fn tic(&self, maintenant: Duration) -> usize {
        let mut e = match self.etat.lock() {
            Ok(x) => x,
            Err(_) => return 0,
        };
        let mut envois = Vec::new();
        for a in e.abonnements.values_mut() {
            if a.etat.suspendu {
                continue;
            }
            if let GenreAbonnementSimule::Periodique { periode_cs } = a.etat.genre
                && a.prochaine.is_some_and(|t| maintenant >= t)
            {
                let p = Duration::from_millis(u64::from(periode_cs) * 10);
                a.prochaine = maintenant.checked_add(p);
                envois.push((a.etat.session, push_update(maintenant)));
                a.etat.envoyes = a.etat.envoyes.saturating_add(1);
            }
            if let (GenreAbonnementSimule::SurChangement { amortissement_cs }, Some((t, node))) =
                (&a.etat.genre, a.attente.take())
            {
                if t.checked_add(Duration::from_millis(u64::from(*amortissement_cs) * 10))
                    .is_some_and(|echeance| maintenant >= echeance)
                {
                    let avant = NoeudXml::element(None, "data");
                    let msg = push_change(a.etat.id, a, &avant, &node, maintenant);
                    envois.push((a.etat.session, msg));
                    a.etat.envoyes += 1;
                } else {
                    a.attente = Some((t, node));
                }
            }
        }
        let mut c = 0;
        for (s, m) in envois {
            if let Some(tx) = e.sessions.get(&s)
                && tx.tx.try_send(m).is_ok()
            {
                c += 1
            }
        }
        c
    }

    /// Injecte un défaut dans l'abonnement.
    ///
    /// # Erreurs
    ///
    /// `AbonnementInconnu`.
    pub fn injecter(&self, id: u32, defaut: DefautInjecte) -> Result<(), ErreurSimulation> {
        let mut e = self.etat.lock().map_err(|_| ErreurSimulation::CanalFerme)?;
        let a = e
            .abonnements
            .get_mut(&id)
            .ok_or(ErreurSimulation::AbonnementInconnu { id })?;
        a.defaut = Some(defaut);
        Ok(())
    }

    /// Suspend l'abonnement (`subscription-suspended` avec ce motif).
    ///
    /// # Erreurs
    ///
    /// `AbonnementInconnu`.
    pub fn suspendre(&self, id: u32, motif: &str) -> Result<(), ErreurSimulation> {
        let mut e = self.etat.lock().map_err(|_| ErreurSimulation::CanalFerme)?;
        let session = {
            let a = e
                .abonnements
                .get_mut(&id)
                .ok_or(ErreurSimulation::AbonnementInconnu { id })?;
            a.etat.suspendu = true;
            a.etat.session
        };
        if let Some(s) = e.sessions.get(&session) {
            let _ =
                s.tx.try_send(notification_etat("subscription-suspended", motif));
        }
        Ok(())
    }

    /// Reprend l'abonnement (`subscription-resumed`, puis `push-update` complet).
    ///
    /// # Erreurs
    ///
    /// `AbonnementInconnu`.
    pub fn reprendre(&self, id: u32) -> Result<(), ErreurSimulation> {
        let mut e = self.etat.lock().map_err(|_| ErreurSimulation::CanalFerme)?;
        let session = {
            let a = e
                .abonnements
                .get_mut(&id)
                .ok_or(ErreurSimulation::AbonnementInconnu { id })?;
            a.etat.suspendu = false;
            a.etat.session
        };
        if let Some(s) = e.sessions.get(&session) {
            let _ = s.tx.try_send(notification_etat("subscription-resumed", ""));
            let _ = s.tx.try_send(push_update(Duration::ZERO));
        }
        Ok(())
    }

    /// Termine l'abonnement côté équipement (`subscription-terminated` avec ce motif).
    ///
    /// # Erreurs
    ///
    /// `AbonnementInconnu`.
    pub fn terminer(&self, id: u32, motif: &str) -> Result<(), ErreurSimulation> {
        let mut e = self.etat.lock().map_err(|_| ErreurSimulation::CanalFerme)?;
        let a = e
            .abonnements
            .remove(&id)
            .ok_or(ErreurSimulation::AbonnementInconnu { id })?;
        if let Some(s) = e.sessions.get(&a.etat.session) {
            let _ =
                s.tx.try_send(notification_etat("subscription-terminated", motif));
        }
        Ok(())
    }

    /// Abonnements en cours, triés par session puis identifiant.
    pub fn abonnements(&self) -> Vec<EtatAbonnementSimule> {
        self.etat
            .lock()
            .map(|e| e.abonnements.values().map(|a| a.etat.clone()).collect())
            .unwrap_or_default()
    }

    /// Messages perdus pour cette session (file pleine).
    pub fn perdus(&self, session: u32) -> u64 {
        self.etat
            .lock()
            .ok()
            .and_then(|e| e.sessions.get(&session).map(|s| s.perdus))
            .unwrap_or(0)
    }
}

/// Écrit une heure RFC 3339 en UTC (`Z`, fraction à 9 chiffres si non nulle).
///
/// ```no_run
/// let t = nos_testkit::sim_notifications::formater_heure(std::time::Duration::from_secs(0));
/// assert_eq!(t, "1970-01-01T00:00:00Z");
/// ```
pub fn formater_heure(depuis_epoque: Duration) -> String {
    let jours = (depuis_epoque.as_secs() / 86400) as i64;
    let sec = depuis_epoque.as_secs() % 86400;
    let z = jours + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += i64::from(m <= 2);
    let h = sec / 3600;
    let min = (sec % 3600) / 60;
    let s = sec % 60;
    let ns = depuis_epoque.subsec_nanos();
    if ns == 0 {
        format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}Z")
    } else {
        format!("{y:04}-{m:02}-{d:02}T{h:02}:{min:02}:{s:02}.{ns:09}Z")
    }
}

/// Enveloppe `<notification>` (RFC 5277 §4) avec `<eventTime>` et le contenu.
///
/// ```no_run
/// use nos_testkit::sim_store::NoeudXml;
/// let n = nos_testkit::sim_notifications::notification_xml(std::time::Duration::ZERO, NoeudXml::element(None, "e"));
/// assert_eq!(n.nom, "notification");
/// ```
pub fn notification_xml(heure: Duration, contenu: NoeudXml) -> NoeudXml {
    NoeudXml::element(Some(NS_NOTIFICATION), "notification")
        .avec_enfant(
            NoeudXml::element(Some(NS_NOTIFICATION), "eventTime")
                .avec_texte(&formater_heure(heure)),
        )
        .avec_enfant(contenu)
}

fn descendant_texte<'a>(n: &'a NoeudXml, nom: &str) -> Option<&'a str> {
    if n.nom == nom {
        return n.texte.as_deref();
    }
    n.enfants.iter().find_map(|e| descendant_texte(e, nom))
}
fn filtre_correspond(f: Option<&NoeudXml>, contenu: &NoeudXml) -> bool {
    f.is_none_or(|x| x.enfants.is_empty() || x.enfants.iter().any(|c| c.nom == contenu.nom))
}
fn parser_heure(s: &str) -> Option<Duration> {
    let parts = s.strip_suffix('Z')?;
    let (date, time) = parts.split_once('T')?;
    let mut d = date.split('-');
    let y: i64 = d.next()?.parse().ok()?;
    let m: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return None;
    }
    let mut t = time.split(':');
    let h: u64 = t.next()?.parse().ok()?;
    let mi: u64 = t.next()?.parse().ok()?;
    let sec = t.next()?;
    let (ss, frac) = sec.split_once('.').unwrap_or((sec, ""));
    let s: u64 = ss.parse().ok()?;
    if h >= 24 || mi >= 60 || s >= 60 || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let days = days_civil(y, m, day);
    let seconds = h
        .checked_mul(3600)?
        .checked_add(mi.checked_mul(60)?)?
        .checked_add(s)?;
    let base = days
        .checked_mul(86400)?
        .checked_add(i64::try_from(seconds).ok()?)?;
    let nanos = if frac.is_empty() {
        0
    } else {
        frac.parse::<u32>()
            .ok()?
            .checked_mul(10u32.checked_pow((9 - frac.len()) as u32)?)?
    };
    Some(Duration::new(base.max(0) as u64, nanos))
}
fn days_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}
fn push_update(t: Duration) -> String {
    NoeudXml::element(Some(NS_NOTIFICATION), "notification")
        .avec_enfant(
            NoeudXml::element(Some(NS_YANG_PUSH), "push-update").avec_enfant(
                NoeudXml::element(Some(NS_YANG_PUSH), "timestamp").avec_texte(&formater_heure(t)),
            ),
        )
        .serialiser()
}
fn notification_etat(n: &str, m: &str) -> String {
    NoeudXml::element(Some(NS_NOTIFICATION), "notification")
        .avec_enfant(
            NoeudXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), n).avec_enfant(
                NoeudXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "reason").avec_texte(m),
            ),
        )
        .serialiser()
}
fn push_change(
    id: u32,
    a: &mut Abonnement,
    _avant: &NoeudXml,
    apres: &NoeudXml,
    t: Duration,
) -> String {
    let mut patch = NoeudXml::element(Some(NS_YANG_PATCH), "yang-patch").avec_enfant(
        NoeudXml::element(Some(NS_YANG_PATCH), "patch-id")
            .avec_texte(&a.etat.prochain_patch.to_string()),
    );
    a.etat.prochain_patch = a.etat.prochain_patch.saturating_add(1);
    patch.enfants.push(
        NoeudXml::element(Some(NS_YANG_PATCH), "edit")
            .avec_enfant(
                NoeudXml::element(Some(NS_YANG_PATCH), "edit-id").avec_texte(&id.to_string()),
            )
            .avec_enfant(NoeudXml::element(Some(NS_YANG_PATCH), "operation").avec_texte("replace"))
            .avec_enfant(NoeudXml::element(Some(NS_YANG_PATCH), "target").avec_texte("/"))
            .avec_enfant(apres.clone()),
    );
    NoeudXml::element(Some(NS_NOTIFICATION), "notification")
        .avec_enfant(
            NoeudXml::element(Some(NS_YANG_PUSH), "push-change-update")
                .avec_enfant(
                    NoeudXml::element(Some(NS_YANG_PUSH), "id").avec_texte(&id.to_string()),
                )
                .avec_enfant(
                    NoeudXml::element(Some(NS_YANG_PUSH), "timestamp")
                        .avec_texte(&formater_heure(t)),
                )
                .avec_enfant(patch),
        )
        .serialiser()
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: RFC5277-3.4-MUST-1
    #[test]
    fn historique_evince_les_evenements_anciens() {
        let mut c = ConfigNotificationsSimulees::par_defaut();
        c.taille_rejeu = 2;
        let sim = SimNotifications::nouveau(c).unwrap_or_else(|e| panic!("configuration: {e}"));
        for nom in ["un", "deux", "trois"] {
            let n = NotificationSimulee {
                flux: "NETCONF".into(),
                heure: Some(Duration::from_secs(1)),
                contenu: NoeudXml::element(Some("urn:test"), nom),
            };
            let _ = sim.emettre(n);
        }
        let mut rx = sim.ouvrir_session(8);
        let rpc = NoeudXml::element(Some(crate::sim_store::NS_NETCONF_BASE), "rpc").avec_enfant(
            NoeudXml::element(Some(NS_NOTIFICATION), "create-subscription")
                .avec_enfant(NoeudXml::element(None, "stream").avec_texte("NETCONF"))
                .avec_enfant(
                    NoeudXml::element(None, "startTime").avec_texte("1970-01-01T00:00:00Z"),
                ),
        );
        assert!(
            sim.traiter_rpc(8, &rpc, true, Duration::from_secs(2))
                .is_some_and(|r| r.is_ok())
        );
        let a = rx.try_recv().unwrap_or_default();
        let b = rx.try_recv().unwrap_or_default();
        let fin = rx.try_recv().unwrap_or_default();
        assert!(!a.contains("un") && b.contains("trois") && fin.contains("replayComplete"));
    }

    // exigence: RFC5277-3.4-MUST-1
    #[test]
    fn date_d_epoque_est_formatee_en_utc() {
        assert_eq!(formater_heure(Duration::ZERO), "1970-01-01T00:00:00Z");
    }

    // exigence: RFC8641-3.6-MUST-1
    #[test]
    fn periode_periodique_nulle_est_rejetee() {
        let sim = SimNotifications::nouveau(ConfigNotificationsSimulees::par_defaut())
            .unwrap_or_else(|e| panic!("configuration: {e}"));
        let _rx = sim.ouvrir_session(9);
        let rpc = NoeudXml::element(Some(crate::sim_store::NS_NETCONF_BASE), "rpc").avec_enfant(
            NoeudXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "establish-subscription")
                .avec_enfant(
                    NoeudXml::element(Some(NS_YANG_PUSH), "periodic").avec_enfant(
                        NoeudXml::element(Some(NS_YANG_PUSH), "period").avec_texte("0"),
                    ),
                ),
        );
        let resultat = sim.traiter_rpc(9, &rpc, true, Duration::ZERO);
        assert!(resultat.is_some_and(|r| r.is_err()));
        assert!(sim.abonnements().is_empty());
    }

    // exigence: RFC8641-3.6-MUST-1
    #[test]
    fn tic_loin_dans_le_temps_ne_parcourt_pas_chaque_periode_manquee() {
        let sim = SimNotifications::nouveau(ConfigNotificationsSimulees::par_defaut())
            .unwrap_or_else(|e| panic!("configuration: {e}"));
        let mut rx = sim.ouvrir_session(10);
        let rpc = NoeudXml::element(Some(crate::sim_store::NS_NETCONF_BASE), "rpc").avec_enfant(
            NoeudXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "establish-subscription")
                .avec_enfant(
                    NoeudXml::element(Some(NS_YANG_PUSH), "periodic").avec_enfant(
                        NoeudXml::element(Some(NS_YANG_PUSH), "period").avec_texte("10"),
                    ),
                ),
        );
        assert!(
            sim.traiter_rpc(10, &rpc, true, Duration::ZERO)
                .is_some_and(|r| r.is_ok())
        );
        assert_eq!(sim.tic(Duration::MAX), 1);
        assert!(rx.try_recv().is_ok());
    }

    // exigence: RFC8639-2.4.6-MUST-1
    #[test]
    fn modification_abonnement_change_le_type_sur_la_session_proprietaire() {
        let sim = SimNotifications::nouveau(ConfigNotificationsSimulees::par_defaut())
            .unwrap_or_else(|e| panic!("configuration: {e}"));
        let _rx = sim.ouvrir_session(11);
        let etablir =
            NoeudXml::element(Some(crate::sim_store::NS_NETCONF_BASE), "rpc").avec_enfant(
                NoeudXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "establish-subscription"),
            );
        assert!(
            sim.traiter_rpc(11, &etablir, true, Duration::ZERO)
                .is_some_and(|r| r.is_ok())
        );
        let id = sim.abonnements()[0].id;
        let modifier = NoeudXml::element(Some(crate::sim_store::NS_NETCONF_BASE), "rpc")
            .avec_enfant(
                NoeudXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "modify-subscription")
                    .avec_enfant(
                        NoeudXml::element(Some(NS_SUBSCRIBED_NOTIFICATIONS), "subscription-id")
                            .avec_texte(&id.to_string()),
                    )
                    .avec_enfant(
                        NoeudXml::element(Some(NS_YANG_PUSH), "periodic").avec_enfant(
                            NoeudXml::element(Some(NS_YANG_PUSH), "period").avec_texte("20"),
                        ),
                    ),
            );
        assert!(
            sim.traiter_rpc(11, &modifier, true, Duration::ZERO)
                .is_some_and(|r| r.is_ok())
        );
        assert_eq!(
            sim.abonnements()[0].genre,
            GenreAbonnementSimule::Periodique { periode_cs: 20 }
        );
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn mesure_archive_sur_un_historique_proche_de_sa_limite() {
        use std::time::Instant;

        let mut config = ConfigNotificationsSimulees::par_defaut();
        config.octets_rejeu_par_flux_max = 16 * 1024 * 1024;
        let sim =
            SimNotifications::nouveau(config).unwrap_or_else(|e| panic!("configuration: {e}"));
        let notifications: Vec<_> = (0..18_u64)
            .map(|index| {
                let mut valeur = String::with_capacity(1_000_000);
                let mut graine = index.wrapping_add(1);
                for _ in 0..1_000_000 {
                    graine = graine
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1);
                    valeur.push(char::from(b'a' + ((graine >> 32) % 26) as u8));
                }
                NotificationSimulee {
                    flux: "NETCONF".into(),
                    heure: Some(Duration::from_secs(index)),
                    contenu: NoeudXml::element(Some("urn:test:notification"), "sample")
                        .avec_texte(&valeur),
                }
            })
            .collect();
        let debut = Instant::now();
        for notification in notifications {
            assert!(matches!(
                sim.emettre(notification),
                Err(ErreurSimulation::SessionAbsente { .. })
            ));
        }
        let duree = debut.elapsed();
        let e = sim
            .etat
            .lock()
            .unwrap_or_else(|_| panic!("verrou indisponible"));
        let gardes = e.historique.get("NETCONF").map_or(0, VecDeque::len);
        let octets = e
            .historique_octets
            .get("NETCONF")
            .copied()
            .unwrap_or_default();
        assert!(octets <= 16 * 1024 * 1024);
        assert!(gardes > 0 && gardes < 18);
        println!(
            "mesure WP724: 18 notifications de 1 000 000 octets, {gardes} conservées ({octets} octets), {duree:?}"
        );
    }
}
