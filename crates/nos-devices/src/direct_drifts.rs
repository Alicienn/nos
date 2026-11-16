//! Détection des écarts en direct : les changements poussés par l'équipement (YANG-Push, gNMI)
//! sont comparés, feuille par feuille, à la configuration attendue (copie gardée par M3).
//!
//! Contrat J7 (WP702, section 5). Corps réalisés par WP714.
//!
//! Le détecteur est une **machine à états pure** : il ne lit pas l'horloge (l'instant vient de
//! chaque appel), n'ouvre aucune connexion et ne bloque jamais. Ses entrées sont les événements
//! de `nos_connect::subscriptions` convertis en [`ChangeNotification`], les débuts et fins des
//! transactions de l'orchestrateur, et le temps qui passe ([`DirectDriftDetector::deadline`]).
//! Ses sorties sont des [`DriftEvent`] (écart confirmé, écart résolu, resynchronisation
//! programmée). La comparaison complète de l'état est déléguée à un [`Resynchronizer`].
//!
//! Règles fixes :
//!
//! 1. **Zéro faux écart dû à l'orchestrateur** : un changement sous un chemin d'une transaction
//!    ouverte, ou fermée depuis moins de `grace_window`, est mis de côté ; à la fin de la fenêtre,
//!    la **dernière** valeur observée de chaque chemin mis de côté est comparée à l'attendu (qui
//!    contient alors le commit) : seuls les vrais écarts restent.
//! 2. **Amortissement** : un écart n'est confirmé qu'après `damping` sans retour à la valeur
//!    attendue ; un retour pendant ce délai n'émet rien.
//! 3. **Idempotence** : un écart déjà signalé n'est pas resignalé tant qu'il n'est pas résolu.
//! 4. **Données d'état ignorées** : un chemin `config false` n'est jamais un écart.
//! 5. **Défauts** : une valeur observée égale au défaut du schéma d'une feuille absente de la
//!    copie gardée n'est pas un écart (`with-defaults`, RFC 6243).
//! 6. **Toute perte donne une resynchronisation** : trou de séquence, mise à jour incomplète,
//!    perte de file, coupure, débordement des écarts en attente.
//! 7. **Repli** : un équipement sans télémétrie poussée est suivi par sondage espacé
//!    ([`ChangeSource::Poll`]), via le même [`Resynchronizer`].

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use nos_connect::subscriptions::{ResynchronizationCause, ObservedChange};
use nos_connect::notifications::DateTime;
use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::value::DataValue;
use nos_store::engine::DeviceId;

use crate::errors::DriftError;

/// Ce que l'équipement offre pour être suivi, tel que lu à la connexion (capacités NETCONF,
/// modules annoncés, `Capabilities` gNMI).
///
/// ```
/// use nos_devices::direct_drifts::TelemetryOffer;
/// let o = TelemetryOffer::default();
/// assert!(!o.yang_push_on_change);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TelemetryOffer {
    /// YANG-Push `on-change` (modules `ietf-subscribed-notifications`, `ietf-yang-push` avec la
    /// fonction `on-change`, et `:interleave`).
    pub yang_push_on_change: bool,
    /// YANG-Push périodique seulement.
    pub yang_periodic_push: bool,
    /// gNMI `Subscribe` `ON_CHANGE`.
    pub gnmi_on_change: bool,
    /// gNMI `Subscribe` `SAMPLE`.
    pub gnmi_sample: bool,
}

/// Source des changements d'un équipement suivi.
///
/// ```
/// use nos_devices::direct_drifts::ChangeSource;
/// let s = ChangeSource::Poll { period: std::time::Duration::from_secs(300) };
/// assert!(matches!(s, ChangeSource::Poll { .. }));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeSource {
    /// YANG-Push `on-change` sur `running`.
    YangPushOnChange,
    /// YANG-Push périodique sur `running` (période en centisecondes).
    YangPushPeriodic {
        /// Période, en centisecondes.
        period_cs: u32,
    },
    /// gNMI `ON_CHANGE`.
    GnmiOnChange,
    /// gNMI `SAMPLE`.
    GnmiSample {
        /// Intervalle.
        interval: Duration,
    },
    /// Repli : relecture complète programmée toutes les `period`.
    Poll {
        /// Période entre deux relectures.
        period: Duration,
    },
}

/// Choisit la source, dans cet ordre de préférence : YANG-Push `on-change`, gNMI `ON_CHANGE`,
/// YANG-Push périodique, gNMI `SAMPLE`, sondage. Les périodes viennent de `settings`
/// (`period_sample`, `period_poll`). Pure.
///
/// ```no_run
/// use nos_devices::direct_drifts::{choose_source, TelemetryOffer, DetectorSettings, ChangeSource};
/// let s = choose_source(&TelemetryOffer::default(), &DetectorSettings::by_default());
/// assert!(matches!(s, ChangeSource::Poll { .. }));
/// ```
pub fn choose_source(offer: &TelemetryOffer, settings: &DetectorSettings) -> ChangeSource {
    if offer.yang_push_on_change {
        ChangeSource::YangPushOnChange
    } else if offer.gnmi_on_change {
        ChangeSource::GnmiOnChange
    } else if offer.yang_periodic_push {
        ChangeSource::YangPushPeriodic {
            period_cs: u32::try_from(settings.period_sample.as_millis() / 10)
                .unwrap_or(u32::MAX),
        }
    } else if offer.gnmi_sample {
        ChangeSource::GnmiSample {
            interval: settings.period_sample,
        }
    } else {
        ChangeSource::Poll {
            period: settings.period_poll,
        }
    }
}

/// Contenu d'une notification de changement.
#[derive(Clone)]
pub enum ChangeContent {
    /// Changements feuille à feuille (`push-change-update`, mises à jour gNMI).
    Delta(Vec<ObservedChange>),
    /// Vue complète de la sélection (`push-update`, état initial gNMI) : comparée à l'attendu
    /// **sous la sélection seulement**.
    Complete(DataTree),
    /// La source signale une perte : resynchronisation complète.
    Resynchronize(ResynchronizationCause),
    /// La source est perdue (abonnement terminé, refusé, coupure définitive) : le détecteur
    /// passe l'équipement en sondage et programme une relecture.
    LostSource {
        /// Raison courte, sans secret.
        reason: String,
    },
}

impl fmt::Debug for ChangeContent {
    /// Sans valeurs : nombre de changements ou de nœuds.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChangeContent::Delta(c) => f.debug_tuple("Delta").field(&c.len()).finish(),
            ChangeContent::Complete(a) => f.debug_tuple("Complet").field(&a.size()).finish(),
            ChangeContent::Resynchronize(c) => {
                f.debug_tuple("Resynchroniser").field(c).finish()
            }
            ChangeContent::LostSource { reason } => f
                .debug_struct("SourcePerdue")
                .field("raison", reason)
                .finish(),
        }
    }
}

/// Une entrée du détecteur.
///
/// ```no_run
/// # fn exemple(n: &nos_devices::direct_drifts::ChangeNotification) {
/// println!("{} {}", n.device, n.received);
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ChangeNotification {
    /// Équipement.
    pub device: DeviceId,
    /// Instant de réception (horloge de l'orchestrateur ; sert de « maintenant »).
    pub received: DateTime,
    /// Contenu.
    pub content: ChangeContent,
}

/// Valeur attendue d'une feuille, lue dans la copie gardée.
///
/// ```
/// use nos_devices::direct_drifts::ExpectedValue;
/// assert_eq!(ExpectedValue::Absent, ExpectedValue::Absent);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum ExpectedValue {
    /// La feuille n'existe pas et n'a pas de défaut.
    Absent,
    /// Valeur explicite.
    Explicit(DataValue),
    /// Absente de la copie, mais le schéma donne ce défaut (une observation égale n'est pas un
    /// écart).
    DefaultValue(DataValue),
}

impl fmt::Debug for ExpectedValue {
    /// Sans la valeur (elle peut être secrète).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExpectedValue::Absent => f.write_str("Absente"),
            ExpectedValue::Explicit(_) => f.write_str("Explicite(…)"),
            ExpectedValue::DefaultValue(_) => f.write_str("Defaut(…)"),
        }
    }
}

/// Accès à la configuration attendue (copie gardée par M3, schéma par M1). Implémenté par WP714
/// sur `nos-store` ; les tests en donnent un en mémoire. Doit être rapide (pas de réseau) :
/// une lecture d'empreinte de branche ou de feuille, jamais une copie complète de l'arbre
/// (`BRIEF-PERF-8`).
pub trait ExpectedConfiguration: Send + Sync {
    /// Valeur attendue de la feuille `path`.
    ///
    /// # Erreurs
    ///
    /// [`DriftError::ReadConfiguration`], [`DriftError::InvalidData`] (hors schéma).
    fn value_expected(
        &self,
        device: &DeviceId,
        path: &DataPath,
    ) -> Result<ExpectedValue, DriftError>;

    /// `true` si `path` est de la configuration (`config true`) ; `false` pour l'état.
    fn is_configuration(&self, device: &DeviceId, path: &DataPath) -> bool;
}

/// Motif d'une relecture complète.
///
/// ```
/// use nos_devices::direct_drifts::ResynchronizationPattern;
/// assert!(matches!(ResynchronizationPattern::Poll, ResynchronizationPattern::Poll));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResynchronizationPattern {
    /// Signalée par la source.
    Source(ResynchronizationCause),
    /// Échéance du sondage de repli.
    Poll,
    /// Source perdue, passage en sondage.
    LostSource,
    /// Trop d'écarts en attente pour cet équipement.
    Overflow,
    /// Demandée par l'appelant ([`DirectDriftDetector::resynchronize`]).
    Requested,
}

/// Programme une comparaison complète de l'état **sans attendre** qu'elle
/// soit faite. L'appelant rappelle [`DirectDriftDetector::resynchronization_terminated`] quand
/// elle l'est. Deux demandes pour le même équipement avant la fin n'en font qu'une.
pub trait Resynchronizer: Send + Sync {
    /// Programme la relecture.
    ///
    /// # Erreurs
    ///
    /// [`DriftError::Application`] (file pleine, programmeur arrêté).
    fn schedule_at(
        &self,
        device: &DeviceId,
        pattern: ResynchronizationPattern,
    ) -> Result<(), DriftError>;
}

/// Identifiant d'une transaction de l'orchestrateur, tel que donné par M4 (le détecteur ne
/// dépend pas de `nos-txn`).
///
/// ```
/// use nos_devices::direct_drifts::LocalTransactionId;
/// assert_eq!(LocalTransactionId(4).0, 4);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LocalTransactionId(pub u64);

/// Un écart confirmé. `Debug` ne montre **pas** les valeurs (une valeur de configuration peut être
/// un secret) : seulement leur présence.
#[derive(Clone, PartialEq, Eq)]
pub struct DirectDriftDetected {
    /// Équipement.
    pub device: DeviceId,
    /// Feuille (ou nœud supprimé).
    pub path: DataPath,
    /// Valeur attendue (`None` : absente).
    pub expected: Option<DataValue>,
    /// Valeur observée (`None` : supprimée).
    pub observe: Option<DataValue>,
    /// Première observation.
    pub first_seen: DateTime,
    /// Confirmation (fin de l'amortissement).
    pub confirmed: DateTime,
    /// Source.
    pub source: ChangeSource,
}

impl fmt::Debug for DirectDriftDetected {
    /// Sans les valeurs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EcartDirectDetecte")
            .field("equipement", &self.device)
            .field("chemin", &self.path)
            .field("attendu_present", &self.expected.is_some())
            .field("observe_present", &self.observe.is_some())
            .field("premier_vu", &self.first_seen)
            .field("confirme", &self.confirmed)
            .field("source", &self.source)
            .finish()
    }
}

/// Sortie du détecteur, dans l'ordre de production.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriftEvent {
    /// Écart confirmé (une seule fois par chemin tant qu'il n'est pas résolu).
    Drift(DirectDriftDetected),
    /// Un écart signalé a disparu (valeur revenue à l'attendu, ou relecture en phase).
    Resolved {
        /// Équipement.
        device: DeviceId,
        /// Chemin.
        path: DataPath,
        /// Instant.
        a: DateTime,
    },
    /// Une relecture complète a été programmée.
    ScheduledResynchronization {
        /// Équipement.
        device: DeviceId,
        /// Motif.
        pattern: ResynchronizationPattern,
    },
}

/// Réglages du détecteur (`BRIEF-PERF-8` : tout est borné par équipement, rien ne dépend du
/// nombre total d'équipements sauf `max_devices`). Les sous-budgets locaux sont également
/// soumis à l'arbitre mémoire global J7 : 570 425 344 octets partagés entre toutes les connexions
/// et tous les répartiteurs, abonnements, détecteurs et tables d'alarmes. Toute charge est
/// réservée avant allocation ; au plafond global, le changement est abandonné, compté comme perte
/// et déclenche une resynchronisation sans allocation supplémentaire.
///
/// ```
/// let r = nos_devices::direct_drifts::DetectorSettings::by_default();
/// assert_eq!(r.damping, std::time::Duration::from_millis(500));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorSettings {
    /// Amortissement avant confirmation (défaut 500 ms).
    pub damping: Duration,
    /// Fenêtre de grâce après la fin d'une transaction de l'orchestrateur (défaut 2 s).
    pub grace_window: Duration,
    /// Période du sondage de repli (défaut 300 s).
    pub period_poll: Duration,
    /// Intervalle d'échantillonnage gNMI ou période YANG-Push quand seule l'offre périodique
    /// existe (défaut 60 s).
    pub period_sample: Duration,
    /// Équipements suivis au plus (défaut 20 000).
    pub max_devices: usize,
    /// Écarts en attente (amortissement ou fenêtre) par équipement ; au-delà : tout est oublié et
    /// une relecture est programmée (défaut 1 024).
    pub pending_max: usize,
    /// Octets de changements en attente par équipement (défaut 8 Mio).
    pub max_wait_bytes: usize,
    /// Écarts signalés non résolus gardés par équipement ; au-delà : relecture (défaut 4 096).
    pub signaled_max: usize,
    /// Octets des écarts signalés par équipement (défaut 16 Mio).
    pub signaled_max_bytes: usize,
    /// Budget total d'octets des changements suivis par ce détecteur (défaut 128 Mio).
    pub detector_max_bytes: usize,
}

impl DetectorSettings {
    /// Durées 500 ms, 2 s, 300 s, 60 s ; 20 000 équipements ; 1 024 / 8 Mio en attente,
    /// 4 096 / 16 Mio signalés par équipement, 128 Mio cumulés.
    ///
    /// ```
    /// let r = nos_devices::direct_drifts::DetectorSettings::by_default();
    /// assert_eq!(r.max_devices, 20_000);
    /// ```
    pub fn by_default() -> DetectorSettings {
        DetectorSettings {
            damping: Duration::from_millis(500),
            grace_window: Duration::from_secs(2),
            period_poll: Duration::from_secs(300),
            period_sample: Duration::from_secs(60),
            max_devices: 20_000,
            pending_max: 1024,
            max_wait_bytes: 8 * 1024 * 1024,
            signaled_max: 4096,
            signaled_max_bytes: 16 * 1024 * 1024,
            detector_max_bytes: 128 * 1024 * 1024,
        }
    }

    /// Refuse une période nulle, toute durée supérieure à 24 h et les réglages dont une échéance
    /// composée déborde. Les échéances sont calculées avec `checked_add`; un dépassement rend
    /// `InvalidSettings`, jamais une panique ni une échéance saturée implicite.
    pub fn verify(&self) -> Result<(), DriftError> {
        let day = Duration::from_secs(24 * 60 * 60);
        let invalid = self.damping > day
            || self.grace_window > day
            || self.period_poll.is_zero()
            || self.period_poll > day
            || self.period_sample.is_zero()
            || self.period_sample > day
            || self.max_devices == 0
            || self.pending_max == 0
            || self.max_wait_bytes == 0
            || self.signaled_max == 0
            || self.signaled_max_bytes == 0
            || self.detector_max_bytes == 0
            || self.detector_max_bytes > 128 * 1024 * 1024
            || self.max_wait_bytes > self.detector_max_bytes
            || self.signaled_max_bytes > self.detector_max_bytes;
        if invalid {
            return Err(DriftError::InvalidSettings {
                reason: "durée ou budget hors des limites J7".to_owned(),
            });
        }
        let max_nanos = i64::MAX as u128;
        for duration in [
            self.damping,
            self.grace_window,
            self.period_poll,
            self.period_sample,
        ] {
            if duration.as_nanos() > max_nanos {
                return Err(DriftError::InvalidSettings {
                    reason: "échéance non représentable".to_owned(),
                });
            }
        }
        Ok(())
    }
}

impl Default for DetectorSettings {
    fn default() -> DetectorSettings {
        DetectorSettings::by_default()
    }
}

/// Détecteur d'écarts en direct pour tout un parc. `Send` ; méthodes en `&mut self` (un
/// propriétaire ; pour paralléliser, l'appelant répartit les équipements entre plusieurs
/// détecteurs).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_devices::direct_drifts::*;
/// # fn exemple(expected_value: Arc<dyn ExpectedConfiguration>, resync: Arc<dyn Resynchronizer>,
/// #     eq: nos_store::engine::DeviceId, n: ChangeNotification) -> Result<(), nos_devices::errors::DriftError> {
/// let mut d = DirectDriftDetector::new(DetectorSettings::by_default(), expected_value, resync);
/// d.start(eq, ChangeSource::YangPushOnChange)?;
/// for event in d.process(n)? {
///     println!("{evenement:?}");
/// }
/// # Ok(()) }
/// ```
pub struct DirectDriftDetector {
    settings: DetectorSettings,
    expected_value: Arc<dyn ExpectedConfiguration>,
    resynchronizer: Arc<dyn Resynchronizer>,
    devices: HashMap<DeviceId, DeviceState>,
    guarded_bytes: usize,
}

#[derive(Clone)]
struct PendingChange {
    observe: Option<DataValue>,
    expected: Option<DataValue>,
    first_seen: DateTime,
    deadline: DateTime,
}

#[derive(Clone)]
struct GraceWindow {
    path: DataPath,
    deadline: DateTime,
}

struct DeviceState {
    source: ChangeSource,
    next_deadline: DateTime,
    transactions: HashMap<LocalTransactionId, Vec<DataPath>>,
    grace: Vec<GraceWindow>,
    deferred_items: HashMap<DataPath, (Option<DataValue>, DateTime)>,
    waiting: HashMap<DataPath, PendingChange>,
    signaled: HashMap<DataPath, DirectDriftDetected>,
    resynchronization_in_progress: bool,
}

impl fmt::Debug for DirectDriftDetector {
    /// Réglages seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DetecteurEcartsDirect")
            .field("reglages", &self.settings)
            .field("equipements", &self.devices.len())
            .finish_non_exhaustive()
    }
}

impl DirectDriftDetector {
    /// Détecteur vide.
    pub fn new(
        settings: DetectorSettings,
        expected_value: Arc<dyn ExpectedConfiguration>,
        resynchronizer: Arc<dyn Resynchronizer>,
    ) -> DirectDriftDetector {
        DirectDriftDetector {
            settings,
            expected_value,
            resynchronizer,
            devices: HashMap::new(),
            guarded_bytes: 0,
        }
    }

    /// Commence à suivre un équipement avec cette source. Pour `Poll`, la première relecture
    /// est due à la première [`DirectDriftDetector::deadline`] qui suit `period`.
    ///
    /// # Erreurs
    ///
    /// `AlreadyTracked`, `LimitReached` (`max_devices`). (`Connection` et `AbsentCapability`
    /// viennent de la mise en place de la source par l'appelant, qui les enveloppe.)
    pub fn start(
        &mut self,
        device: DeviceId,
        source: ChangeSource,
    ) -> Result<(), DriftError> {
        self.settings.verify()?;
        if self.devices.contains_key(&device) {
            return Err(DriftError::AlreadyTracked { device });
        }
        if self.devices.len() >= self.settings.max_devices {
            return Err(DriftError::LimitReached {
                what: "équipements suivis".to_owned(),
                limit: self.settings.max_devices,
            });
        }
        let zero = DateTime::from_nanos(0);
        let next_deadline = match source {
            ChangeSource::Poll { period } => {
                add_duration(zero, period).ok_or_else(|| DriftError::InvalidSettings {
                    reason: "première échéance de sondage non représentable".to_owned(),
                })?
            }
            _ => zero,
        };
        self.devices.insert(
            device,
            DeviceState {
                source,
                next_deadline,
                transactions: HashMap::new(),
                grace: Vec::new(),
                deferred_items: HashMap::new(),
                waiting: HashMap::new(),
                signaled: HashMap::new(),
                resynchronization_in_progress: false,
            },
        );
        Ok(())
    }

    /// Arrête le suivi et libère tout l'état de l'équipement (écarts en attente, signalés,
    /// fenêtres).
    ///
    /// # Erreurs
    ///
    /// `UnknownDevice`.
    pub fn stop(&mut self, device: &DeviceId) -> Result<(), DriftError> {
        let state =
            self.devices
                .remove(device)
                .ok_or_else(|| DriftError::UnknownDevice {
                    device: device.clone(),
                })?;
        self.guarded_bytes = self.guarded_bytes.saturating_sub(occupancy_state(&state));
        Ok(())
    }

    /// Traite une notification ; `notification.received` sert de « maintenant » (les échéances
    /// dépassées sont traitées d'abord).
    ///
    /// # Erreurs
    ///
    /// `UnknownDevice`, `InvalidData`, `ReadConfiguration` ; `Application` si la
    /// relecture demandée n'a pas pu être programmée. En cas d'erreur, l'état du détecteur pour
    /// cet équipement est inchangé.
    pub fn process(
        &mut self,
        notification: ChangeNotification,
    ) -> Result<Vec<DriftEvent>, DriftError> {
        let eq = notification.device.clone();
        if !self.devices.contains_key(&eq) {
            return Err(DriftError::UnknownDevice { device: eq });
        }
        let mut events = self.deadline(notification.received);
        match notification.content {
            ChangeContent::Delta(changes) => {
                for change in changes {
                    self.process_delta(&eq, change, notification.received, &mut events)?;
                }
            }
            ChangeContent::Complete(tree) => {
                for (path, node) in tree.browse() {
                    if let Some(value) = node.value()
                        && self.expected_value.is_configuration(&eq, &path)
                    {
                        self.process_delta(
                            &eq,
                            ObservedChange {
                                path,
                                value: Some(value.clone()),
                            },
                            notification.received,
                            &mut events,
                        )?;
                    }
                }
            }
            ChangeContent::Resynchronize(cause) => {
                self.request_resynchronization(
                    &eq,
                    ResynchronizationPattern::Source(cause),
                    &mut events,
                )?;
            }
            ChangeContent::LostSource { .. } => {
                let period = self.settings.period_poll;
                let next_entry =
                    add_duration(notification.received, period).unwrap_or(notification.received);
                if let Some(state) = self.devices.get_mut(&eq) {
                    state.source = ChangeSource::Poll { period };
                    state.next_deadline = next_entry;
                }
                self.request_resynchronization(
                    &eq,
                    ResynchronizationPattern::LostSource,
                    &mut events,
                )?;
            }
        }
        Ok(events)
    }

    /// Fait passer le temps : confirme les écarts dont l'amortissement est fini, ferme les
    /// fenêtres de grâce échues (comparaison ciblée), programme les sondages dus.
    pub fn deadline(&mut self, now: DateTime) -> Vec<DriftEvent> {
        let ids: Vec<DeviceId> = self.devices.keys().cloned().collect();
        let mut results = Vec::new();
        for eq in ids {
            let expires: Vec<DataPath> = self
                .devices
                .get(&eq)
                .map(|e| {
                    e.grace
                        .iter()
                        .filter(|f| f.deadline <= now)
                        .map(|f| f.path.clone())
                        .collect()
                })
                .unwrap_or_default();
            if let Some(state) = self.devices.get_mut(&eq) {
                state.grace.retain(|f| f.deadline > now);
            }
            for path in expires {
                let deferred = self
                    .devices
                    .get_mut(&eq)
                    .and_then(|e| e.deferred_items.remove(&path));
                if let Some((value, received)) = deferred {
                    let _ = self.process_delta(
                        &eq,
                        ObservedChange { path, value },
                        received,
                        &mut results,
                    );
                }
            }
            let due: Vec<(DataPath, PendingChange)> = self
                .devices
                .get(&eq)
                .map(|e| {
                    e.waiting
                        .iter()
                        .filter(|(_, v)| v.deadline <= now)
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                })
                .unwrap_or_default();
            for (path, waiting) in due {
                let can_signal = self.devices.get(&eq).is_some_and(|state| {
                    state.signaled.contains_key(&path)
                        || (state.signaled.len() < self.settings.signaled_max
                            && change_cost(&path, &waiting.observe)
                                .saturating_add(value_cost(waiting.expected.as_ref()))
                                <= self
                                    .settings
                                    .signaled_max_bytes
                                    .saturating_sub(occupancy_signaled(state)))
                });
                if !can_signal {
                    let mut events = Vec::new();
                    let _ = self.request_resynchronization(
                        &eq,
                        ResynchronizationPattern::Overflow,
                        &mut events,
                    );
                    results.extend(events);
                    continue;
                }
                if let Some(state) = self.devices.get_mut(&eq) {
                    state.waiting.remove(&path);
                    let source = state.source;
                    let drift = DirectDriftDetected {
                        device: eq.clone(),
                        path: path.clone(),
                        expected: waiting.expected,
                        observe: waiting.observe,
                        first_seen: waiting.first_seen,
                        confirmed: waiting.deadline,
                        source,
                    };
                    state.signaled.insert(path, drift.clone());
                    results.push(DriftEvent::Drift(drift));
                }
            }
            let poll = self.devices.get(&eq).is_some_and(|e| {
                matches!(e.source, ChangeSource::Poll { .. })
                    && e.next_deadline <= now
            });
            if poll {
                let period = self.settings.period_poll;
                if let Some(state) = self.devices.get_mut(&eq) {
                    state.next_deadline =
                        add_duration(now, period).unwrap_or(now);
                }
                let _ = self.schedule_resync_without_error(
                    &eq,
                    ResynchronizationPattern::Poll,
                    &mut results,
                );
            }
        }
        self.guarded_bytes = self.recalculate_bytes();
        results
    }

    /// Une transaction de l'orchestrateur commence sur ces chemins (sous-arbres) de l'équipement.
    ///
    /// # Erreurs
    ///
    /// `UnknownDevice`.
    pub fn transaction_start(
        &mut self,
        device: &DeviceId,
        transaction: LocalTransactionId,
        paths: Vec<DataPath>,
        _now: DateTime,
    ) -> Result<(), DriftError> {
        let state =
            self.devices
                .get_mut(device)
                .ok_or_else(|| DriftError::UnknownDevice {
                    device: device.clone(),
                })?;
        state.transactions.insert(transaction, paths);
        Ok(())
    }

    /// La transaction est finie (validée ou annulée) : la fenêtre de grâce commence.
    ///
    /// # Erreurs
    ///
    /// `UnknownDevice`.
    pub fn transaction_end(
        &mut self,
        device: &DeviceId,
        transaction: LocalTransactionId,
        now: DateTime,
    ) -> Result<(), DriftError> {
        let paths = self
            .devices
            .get_mut(device)
            .ok_or_else(|| DriftError::UnknownDevice {
                device: device.clone(),
            })?
            .transactions
            .remove(&transaction)
            .ok_or_else(|| DriftError::InvalidData {
                device: device.clone(),
                reason: "fin de transaction inconnue".to_owned(),
            })?;
        let deadline = add_duration(now, self.settings.grace_window).ok_or_else(|| {
            DriftError::InvalidSettings {
                reason: "échéance de grâce non représentable".to_owned(),
            }
        })?;
        let state =
            self.devices
                .get_mut(device)
                .ok_or_else(|| DriftError::UnknownDevice {
                    device: device.clone(),
                })?;
        for path in paths {
            state.grace.push(GraceWindow { path, deadline });
        }
        Ok(())
    }

    /// Programme une relecture complète de l'équipement (motif `Requested`) et oublie ses écarts
    /// en attente.
    ///
    /// # Erreurs
    ///
    /// `UnknownDevice`, `Application`.
    pub fn resynchronize(&mut self, device: &DeviceId) -> Result<(), DriftError> {
        let mut events = Vec::new();
        self.request_resynchronization(
            device,
            ResynchronizationPattern::Requested,
            &mut events,
        )
    }

    /// La relecture complète est faite. `in_phase` : la copie gardée et l'équipement sont égaux
    /// (alors chaque écart signalé devient `Resolved`) ; sinon les écarts signalés sont gardés (le
    /// rapport complet vient de `drifts::verify_drifts`, pas du détecteur).
    ///
    /// # Erreurs
    ///
    /// `UnknownDevice`.
    pub fn resynchronization_terminated(
        &mut self,
        device: &DeviceId,
        in_phase: bool,
        now: DateTime,
    ) -> Result<Vec<DriftEvent>, DriftError> {
        let state =
            self.devices
                .get_mut(device)
                .ok_or_else(|| DriftError::UnknownDevice {
                    device: device.clone(),
                })?;
        state.resynchronization_in_progress = false;
        let mut results = Vec::new();
        if in_phase {
            let paths: Vec<_> = state.signaled.keys().cloned().collect();
            for path in paths {
                state.signaled.remove(&path);
                results.push(DriftEvent::Resolved {
                    device: device.clone(),
                    path,
                    a: now,
                });
            }
        }
        self.guarded_bytes = self.recalculate_bytes();
        Ok(results)
    }

    /// Source courante de l'équipement (après un éventuel passage en sondage).
    pub fn source(&self, device: &DeviceId) -> Option<ChangeSource> {
        self.devices.get(device).map(|e| e.source)
    }

    /// Nombre d'équipements suivis.
    pub fn tracked_count(&self) -> usize {
        self.devices.len()
    }
}

impl DirectDriftDetector {
    fn process_delta(
        &mut self,
        eq: &DeviceId,
        change: ObservedChange,
        received: DateTime,
        outputs: &mut Vec<DriftEvent>,
    ) -> Result<(), DriftError> {
        if !self.expected_value.is_configuration(eq, &change.path) {
            return Ok(());
        }
        let retained = self.devices.get(eq).is_some_and(|state| {
            state.transactions
                .values()
                .flatten()
                .any(|p| paths_overlap(p, &change.path))
                || state
                    .grace
                    .iter()
                    .any(|g| g.deadline > received && paths_overlap(&g.path, &change.path))
        });
        if retained {
            let cost = change_cost(&change.path, &change.value);
            self.verify_budget(eq, cost, true)?;
            let state =
                self.devices
                    .get_mut(eq)
                    .ok_or_else(|| DriftError::UnknownDevice {
                        device: eq.clone(),
                    })?;
            state.deferred_items
                .insert(change.path, (change.value, received));
            self.guarded_bytes = self.recalculate_bytes();
            return Ok(());
        }
        let value_expected = self.expected_value.value_expected(eq, &change.path)?;
        let (expected, identical) = match value_expected {
            ExpectedValue::Absent => (None, change.value.is_none()),
            ExpectedValue::Explicit(v) => {
                (Some(v.clone()), change.value.as_ref() == Some(&v))
            }
            ExpectedValue::DefaultValue(v) => (
                Some(v.clone()),
                change
                    .value
                    .as_ref()
                    .is_none_or(|observe| observe == &v),
            ),
        };
        if identical {
            if let Some(state) = self.devices.get_mut(eq) {
                state.waiting.remove(&change.path);
                if state.signaled.remove(&change.path).is_some() {
                    outputs.push(DriftEvent::Resolved {
                        device: eq.clone(),
                        path: change.path,
                        a: received,
                    });
                }
            }
            self.guarded_bytes = self.recalculate_bytes();
            return Ok(());
        }
        if self
            .devices
            .get(eq)
            .is_some_and(|e| e.signaled.contains_key(&change.path))
        {
            return Ok(());
        }
        if let Some(existing) = self
            .devices
            .get_mut(eq)
            .and_then(|e| e.waiting.get_mut(&change.path))
        {
            existing.observe = change.value;
        } else {
            let deadline = add_duration(received, self.settings.damping).ok_or_else(|| {
                DriftError::InvalidSettings {
                    reason: "échéance d'amortissement non représentable".to_owned(),
                }
            })?;
            let cost = change_cost(&change.path, &change.value)
                .saturating_add(value_cost(expected.as_ref()));
            self.verify_budget(eq, cost, false)?;
            let state =
                self.devices
                    .get_mut(eq)
                    .ok_or_else(|| DriftError::UnknownDevice {
                        device: eq.clone(),
                    })?;
            state.waiting.insert(
                change.path.clone(),
                PendingChange {
                    observe: change.value,
                    expected,
                    first_seen: received,
                    deadline,
                },
            );
        }
        self.guarded_bytes = self.recalculate_bytes();
        if self.settings.damping.is_zero() {
            outputs.extend(self.deadline(received));
        }
        Ok(())
    }

    fn verify_budget(
        &mut self,
        eq: &DeviceId,
        addition: usize,
        deferred: bool,
    ) -> Result<(), DriftError> {
        let state = self
            .devices
            .get(eq)
            .ok_or_else(|| DriftError::UnknownDevice {
                device: eq.clone(),
            })?;
        let device_bytes = occupancy_wait(state);
        let exceeded = if deferred {
            state.deferred_items.len() >= self.settings.pending_max
                || addition
                    > self
                        .settings
                        .max_wait_bytes
                        .saturating_sub(device_bytes)
        } else {
            state.waiting.len() >= self.settings.pending_max
                || addition
                    > self
                        .settings
                        .max_wait_bytes
                        .saturating_sub(device_bytes)
        };
        if self.guarded_bytes.saturating_add(addition) > self.settings.detector_max_bytes || exceeded
        {
            let mut evnt = Vec::new();
            self.request_resynchronization(eq, ResynchronizationPattern::Overflow, &mut evnt)?;
            if let Some(state) = self.devices.get_mut(eq) {
                state.waiting.clear();
                state.deferred_items.clear();
            }
            self.guarded_bytes = self.recalculate_bytes();
            return Err(DriftError::LimitReached {
                what: "changements en attente".to_owned(),
                limit: self.settings.detector_max_bytes,
            });
        }
        Ok(())
    }

    fn request_resynchronization(
        &mut self,
        eq: &DeviceId,
        pattern: ResynchronizationPattern,
        outputs: &mut Vec<DriftEvent>,
    ) -> Result<(), DriftError> {
        let state = self
            .devices
            .get_mut(eq)
            .ok_or_else(|| DriftError::UnknownDevice {
                device: eq.clone(),
            })?;
        state.waiting.clear();
        if !state.resynchronization_in_progress {
            self.resynchronizer.schedule_at(eq, pattern.clone())?;
            state.resynchronization_in_progress = true;
            outputs.push(DriftEvent::ScheduledResynchronization {
                device: eq.clone(),
                pattern,
            });
        }
        self.guarded_bytes = self.recalculate_bytes();
        Ok(())
    }

    fn schedule_resync_without_error(
        &mut self,
        eq: &DeviceId,
        pattern: ResynchronizationPattern,
        outputs: &mut Vec<DriftEvent>,
    ) -> Result<(), DriftError> {
        self.request_resynchronization(eq, pattern, outputs)
    }

    fn recalculate_bytes(&self) -> usize {
        self.devices
            .values()
            .map(occupancy_state)
            .fold(0usize, usize::saturating_add)
    }
}

fn add_duration(time: DateTime, duration: Duration) -> Option<DateTime> {
    let nanos = i64::try_from(duration.as_nanos()).ok()?;
    time
        .nanos()
        .checked_add(nanos)
        .map(DateTime::from_nanos)
}

fn paths_overlap(a: &DataPath, b: &DataPath) -> bool {
    a.is_prefix_of(b) || b.is_prefix_of(a)
}

fn value_cost(value: Option<&DataValue>) -> usize {
    match value {
        None => 0,
        Some(DataValue::Chain(s) | DataValue::Enumeration(s)) => s.len(),
        Some(DataValue::Binary(b)) => b.len(),
        Some(DataValue::Bits(bits)) => bits
            .iter()
            .map(String::len)
            .fold(0usize, usize::saturating_add),
        Some(DataValue::InstanceIdentifier(c)) => display_length(c),
        Some(DataValue::Identityref(i)) => display_length(i),
        Some(_) => std::mem::size_of::<DataValue>(),
    }
}

fn change_cost(path: &DataPath, value: &Option<DataValue>) -> usize {
    display_length(path)
        .saturating_add(value_cost(value.as_ref()))
        .saturating_add(std::mem::size_of::<PendingChange>())
}

struct DisplayCounter(usize);

impl fmt::Write for DisplayCounter {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0 = self.0.saturating_add(text.len());
        Ok(())
    }
}

fn display_length<T: fmt::Display>(value: &T) -> usize {
    use fmt::Write as _;
    let mut counter = DisplayCounter(0);
    let _ = write!(&mut counter, "{value}");
    counter.0
}

fn occupancy_state(state: &DeviceState) -> usize {
    occupancy_wait(state).saturating_add(occupancy_signaled(state))
}

fn occupancy_wait(state: &DeviceState) -> usize {
    state.waiting
        .iter()
        .map(|(c, v)| {
            change_cost(c, &v.observe).saturating_add(value_cost(v.expected.as_ref()))
        })
        .chain(
            state.deferred_items
                .iter()
                .map(|(c, (v, _))| change_cost(c, v)),
        )
        .fold(0usize, usize::saturating_add)
}

fn occupancy_signaled(state: &DeviceState) -> usize {
    state.signaled
        .values()
        .map(|e| {
            change_cost(&e.path, &e.observe).saturating_add(value_cost(e.expected.as_ref()))
        })
        .fold(0usize, usize::saturating_add)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct ExpectedMemory(Mutex<HashMap<(DeviceId, DataPath), ExpectedValue>>);

    impl ExpectedConfiguration for ExpectedMemory {
        fn value_expected(
            &self,
            device: &DeviceId,
            path: &DataPath,
        ) -> Result<ExpectedValue, DriftError> {
            Ok(self
                .0
                .lock()
                .map_err(|_| DriftError::ReadConfiguration {
                    device: device.clone(),
                    reason: "verrou de test empoisonné".to_owned(),
                })?
                .get(&(device.clone(), path.clone()))
                .cloned()
                .unwrap_or(ExpectedValue::Absent))
        }

        fn is_configuration(&self, _device: &DeviceId, _path: &DataPath) -> bool {
            true
        }
    }

    #[derive(Default)]
    struct MemoryResync(Mutex<usize>);

    impl Resynchronizer for MemoryResync {
        fn schedule_at(
            &self,
            device: &DeviceId,
            _pattern: ResynchronizationPattern,
        ) -> Result<(), DriftError> {
            let mut calls = self.0.lock().map_err(|_| DriftError::Application {
                device: device.clone(),
                reason: "verrou de test empoisonné".to_owned(),
            })?;
            *calls += 1;
            Ok(())
        }
    }

    fn device_test() -> DeviceId {
        DeviceId::new("unite").unwrap_or_else(|e| panic!("nom de test valide: {e:?}"))
    }

    fn test_path(name: &str) -> DataPath {
        DataPath::parse(&format!("/test:interfaces/interface[nom='eth0']/{name}"))
            .unwrap_or_else(|e| panic!("chemin de test valide: {e:?}"))
    }

    fn date_test(ms: i64) -> DateTime {
        DateTime::from_nanos(ms * 1_000_000)
    }

    fn build_detector(
        damping: Duration,
    ) -> (DirectDriftDetector, Arc<ExpectedMemory>) {
        let expected_value = Arc::new(ExpectedMemory::default());
        let resync = Arc::new(MemoryResync::default());
        let mut settings = DetectorSettings::by_default();
        settings.damping = damping;
        (
            DirectDriftDetector::new(settings, expected_value.clone(), resync),
            expected_value,
        )
    }

    #[test]
    fn choose_source_respects_preference_order() {
        let offer = TelemetryOffer {
            yang_push_on_change: true,
            gnmi_on_change: true,
            yang_periodic_push: true,
            gnmi_sample: true,
        };
        assert_eq!(
            choose_source(&offer, &DetectorSettings::by_default()),
            ChangeSource::YangPushOnChange
        );
    }

    #[test]
    fn settings_refuse_null_period() {
        let mut settings = DetectorSettings::by_default();
        settings.period_poll = Duration::ZERO;
        assert!(matches!(
            settings.verify(),
            Err(DriftError::InvalidSettings { .. })
        ));
    }

    #[test]
    fn duration_date_bounded_by_i64() {
        assert_eq!(
            add_duration(DateTime::from_nanos(i64::MAX), Duration::from_nanos(1)),
            None
        );
    }

    #[test]
    fn detects_multiple_paths_in_same_device() {
        let (mut detector, expected_value) = build_detector(Duration::ZERO);
        let device = device_test();
        let path_a = test_path("mtu");
        let path_b = test_path("description");
        if let Ok(mut values) = expected_value.0.lock() {
            values.insert(
                (device.clone(), path_a.clone()),
                ExpectedValue::Explicit(DataValue::Uint16(1500)),
            );
            values.insert(
                (device.clone(), path_b.clone()),
                ExpectedValue::Explicit(DataValue::Chain("attendue".to_owned())),
            );
        }
        assert!(
            detector
                .start(device.clone(), ChangeSource::GnmiOnChange)
                .is_ok()
        );
        let events = detector.process(ChangeNotification {
            device,
            received: date_test(1_000),
            content: ChangeContent::Delta(vec![
                ObservedChange {
                    path: path_a,
                    value: Some(DataValue::Uint16(9000)),
                },
                ObservedChange {
                    path: path_b,
                    value: Some(DataValue::Chain("observee".to_owned())),
                },
            ]),
        });
        assert!(matches!(events, Ok(ref e) if e.len() == 2));
    }

    #[test]
    fn close_grace_window_and_compare_deferred_change() {
        let (mut detector, expected_value) = build_detector(Duration::ZERO);
        let device = device_test();
        let path = test_path("mtu");
        if let Ok(mut values) = expected_value.0.lock() {
            values.insert(
                (device.clone(), path.clone()),
                ExpectedValue::Explicit(DataValue::Uint16(9000)),
            );
        }
        assert!(
            detector
                .start(device.clone(), ChangeSource::YangPushOnChange)
                .is_ok()
        );
        let transaction = LocalTransactionId(7);
        assert!(
            detector
                .transaction_start(
                    &device,
                    transaction,
                    vec![path.clone()],
                    date_test(100)
                )
                .is_ok()
        );
        assert!(
            detector
                .transaction_end(&device, transaction, date_test(200))
                .is_ok()
        );
        let during_grace = detector.process(ChangeNotification {
            device: device.clone(),
            received: date_test(300),
            content: ChangeContent::Delta(vec![ObservedChange {
                path: path.clone(),
                value: Some(DataValue::Uint16(8000)),
            }]),
        });
        assert!(matches!(during_grace, Ok(ref e) if e.is_empty()));
        let after_grace = detector.deadline(date_test(2_200));
        assert!(matches!(after_grace.as_slice(), [DriftEvent::Drift(e)] if e.path == path));
    }

    #[test]
    fn rejects_already_tracked_device_and_applies_limit() {
        let (mut detector, _) = build_detector(Duration::ZERO);
        let device = device_test();
        detector.settings.max_devices = 1;
        assert!(
            detector
                .start(device.clone(), ChangeSource::GnmiOnChange)
                .is_ok()
        );
        assert!(matches!(
            detector.start(device.clone(), ChangeSource::GnmiOnChange),
            Err(DriftError::AlreadyTracked { .. })
        ));
        assert!(matches!(
            detector.start(
                DeviceId::new("second").unwrap_or_else(|e| panic!("id valide: {e:?}")),
                ChangeSource::GnmiOnChange
            ),
            Err(DriftError::LimitReached { .. })
        ));
        assert!(detector.stop(&device).is_ok());
        assert_eq!(detector.tracked_count(), 0);
    }

    #[test]
    fn source_lost_passes_to_poll_and_resumption_in_phase_resolves() {
        let (mut detector, expected_value) = build_detector(Duration::ZERO);
        let device = device_test();
        let path = test_path("mtu");
        if let Ok(mut values) = expected_value.0.lock() {
            values.insert(
                (device.clone(), path.clone()),
                ExpectedValue::Explicit(DataValue::Uint16(1500)),
            );
        }
        assert!(
            detector
                .start(device.clone(), ChangeSource::GnmiOnChange)
                .is_ok()
        );
        let drift = detector.process(ChangeNotification {
            device: device.clone(),
            received: date_test(100),
            content: ChangeContent::Delta(vec![ObservedChange {
                path: path.clone(),
                value: Some(DataValue::Uint16(9000)),
            }]),
        });
        assert!(matches!(drift, Ok(ref e) if e.len() == 1));
        assert!(
            detector
                .process(ChangeNotification {
                    device: device.clone(),
                    received: date_test(200),
                    content: ChangeContent::LostSource {
                        reason: "flux terminé".to_owned(),
                    },
                })
                .is_ok()
        );
        assert!(matches!(
            detector.source(&device),
            Some(ChangeSource::Poll { .. })
        ));
        let resolved_items = detector.resynchronization_terminated(&device, true, date_test(300));
        assert!(
            matches!(resolved_items, Ok(ref e) if e.len() == 1 && matches!(e[0], DriftEvent::Resolved { .. }))
        );
        assert!(detector.resynchronize(&device).is_ok());
    }

    #[test]
    fn source_choice_covers_fallback_modes() {
        let settings = DetectorSettings::by_default();
        let mut offer = TelemetryOffer {
            gnmi_on_change: true,
            ..TelemetryOffer::default()
        };
        assert_eq!(
            choose_source(&offer, &settings),
            ChangeSource::GnmiOnChange
        );
        offer.gnmi_on_change = false;
        offer.yang_periodic_push = true;
        assert_eq!(
            choose_source(&offer, &settings),
            ChangeSource::YangPushPeriodic { period_cs: 6000 }
        );
        offer.yang_periodic_push = false;
        offer.gnmi_sample = true;
        assert_eq!(
            choose_source(&offer, &settings),
            ChangeSource::GnmiSample {
                interval: settings.period_sample
            }
        );
    }
}
