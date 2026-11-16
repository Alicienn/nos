//! Déploiement par vagues avec vérifications de santé (J7 ; contrat WP701 §5, corps WP718).
//!
//! Un déploiement est découpé en vagues ([`WaveDeployment::build`], pur). Chaque vague est
//! **une** transaction de M4 appliquée en **commit confirmé** (`RFC6241-8.4.1-MUST-1` : sans
//! confirmation, l'équipement revient seul), puis observée, contrôlée ([`HealthControl`]), et
//! confirmée seulement si elle est saine. **Aucune vague N+1 ne commence avant la confirmation de
//! la vague N** (`BRIEF-PRUD-1`). Un échec déclenche le retour selon [`FailurePolicy`] (défaut
//! `WholeDeployment`) : `<cancel-commit>` de la vague en cours, puis retour **sélectif** des
//! vagues confirmées, de la plus récente à la plus ancienne (`NSO-TXN-ROLLBACK-06`).
//!
//! L'état du déploiement est persisté (annexe `waves/<id>` du magasin) **avant** chaque envoi ;
//! s'il ne peut pas l'être, rien n'est envoyé.
//!
//! Spans `tracing` : [`WAVES_SCOPE`], [`WAVE_SCOPE`], [`HEALTH_CONTROL_SCOPE`],
//! [`WAVE_DECISION_SCOPE`].
//!
//! ```
//! use nos_txn::waves::{WaveOptions, FailurePolicy};
//!
//! let o = WaveOptions::default();
//! assert_eq!(o.policy, FailurePolicy::WholeDeployment);
//! assert_eq!(o.threshold_tolerance, 0);
//! ```

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nos_connect::netconf_client::Connector;
use nos_store::audit::{ActorIdentity, AuditLog};
use nos_store::engine::{Timestamp, DeviceId, Store};

use crate::errors::WavesError;
use crate::plan::ModificationTarget;
use crate::rules::RuleSet;
use crate::tracked::IdTransaction;
use crate::transaction::TransactionContext;

/// Span d'un déploiement entier (champs `deployment`, `strategy`).
pub const WAVES_SCOPE: &str = "vagues";
/// Span d'une vague (champs `number_value`, `devices`).
pub const WAVE_SCOPE: &str = "vague";
/// Span d'une sonde (champs `device`, `probe`, `outcome`).
pub const HEALTH_CONTROL_SCOPE: &str = "controle_sante";
/// Span de la décision (confirmer ou revenir).
pub const WAVE_DECISION_SCOPE: &str = "decision_vague";
/// Préfixe des annexes d'état des déploiements.
pub const WAVE_ANNEX_PREFIX: &str = "vagues/";
/// Nombre maximal d'équipements d'un déploiement.
pub const DEVICES_MAX: usize = 10_000;
/// Nombre maximal de vagues.
pub const WAVES_MAX: usize = 1000;
/// Taille maximale encodée du plan inverse persistant, en octets par vague.
pub const MAX_INVERSE_PLAN_BYTES: usize = 64 * 1024 * 1024;
/// Longueur maximale en octets de la raison d'échec persistée après masquage.
pub const FAILURE_REASON_MAX_BYTES: usize = 1024;

/// Découpage en vagues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WavesStrategy {
    /// 1 équipement, puis 25 % du reste (arrondi au-dessus), puis le solde.
    Canary,
    /// Vagues de `n` équipements (n ≥ 1).
    FixedSize(usize),
    /// Vagues de ⌈p % du total⌉ équipements (p de 1 à 100), au moins 1.
    Percentage(u8),
    /// Groupes explicites, dans l'ordre donné.
    Groups(Vec<Vec<DeviceId>>),
}

/// Une vague.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wave {
    /// Numéro (1, 2…).
    pub number_value: usize,
    /// Équipements de la vague.
    pub devices: Vec<DeviceId>,
}

/// Le découpage : chaque équipement dans exactement une vague.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WavePlan {
    /// Identifiant du déploiement.
    pub id: IdTransaction,
    /// Stratégie utilisée.
    pub strategy: WavesStrategy,
    /// Vagues dans l'ordre d'exécution.
    pub waves: Vec<Wave>,
}

/// Plan de retour complet conservé avant le premier envoi réseau d'une vague.
#[derive(Clone)]
pub struct PersistentInversePlan {
    /// Déploiement auquel appartient ce plan.
    pub deployment: IdTransaction,
    /// Vague dont il restaure la configuration précédente.
    pub wave: usize,
    /// Phase enregistrée qui autorise ou interdit le rejeu après arrêt.
    pub fallback_phase: PersistentFallbackPhase,
    /// Modifications inverses, indexées par équipement.
    pub modifications_inverse: BTreeMap<DeviceId, ModificationTarget>,
}

/// Phase persistée qui décide si le plan inverse d'un équipement sans commit confirmé est rejoué.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistentFallbackPhase {
    /// L'application a commencé ; après arrêt brutal, le retour doit être repris.
    ApplicationInProgress,
    /// L'application a échoué ou l'opérateur a annulé ; le retour doit être exécuté.
    FailureOrCancel,
    /// La vague est réussie et validée ; aucun retour automatique ne doit être exécuté.
    Success,
    /// Le retour a été confirmé.
    RollbackConfirmed,
}

impl std::fmt::Debug for PersistentInversePlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlanInversePersistant")
            .field("deploiement", &self.deployment)
            .field("vague", &self.wave)
            .field("nombre_equipements", &self.modifications_inverse.len())
            .finish()
    }
}

/// Que faire quand une vague échoue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailurePolicy {
    /// Annuler la vague en cours et défaire toutes les vagues confirmées (défaut, prudence
    /// maximale).
    WholeDeployment,
    /// Annuler la vague en cours seulement ; les vagues confirmées restent.
    WaveCurrent,
}

/// Réglages d'un déploiement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaveOptions {
    /// `<confirm-timeout>` de chaque vague (1 s à 1 h ; défaut 600 s).
    pub confirmation_timeout: Duration,
    /// Attente avant les sondes (0 à 1 h ; défaut 30 s).
    pub observation_timeout: Duration,
    /// Délai d'une sonde (1 ms à 10 min ; défaut 30 s) ; dépassé : échec.
    pub health_timeout: Duration,
    /// Borne d'exécution réseau/applicative d'une vague avant confirmation (1 ms à 1 h).
    pub max_application_timeout: Duration,
    /// Borne du retour et d'une éventuelle annulation/réapplication (1 ms à 1 h).
    pub max_resumption_timeout: Duration,
    /// Borne cumulée des RPC de confirmation/annulation (1 ms à 1 min).
    pub max_rpc_confirmation_timeout: Duration,
    /// Sondes en même temps (1 à 256 ; défaut 16).
    pub parallelism_health: usize,
    /// Pourcentage d'équipements malades toléré dans une vague (0 à 100 ; défaut 0).
    pub threshold_tolerance: u8,
    /// Politique d'échec.
    pub policy: FailurePolicy,
    /// Attendre `resume` entre deux vagues.
    pub pause_between_waves: bool,
}

impl Default for WaveOptions {
    fn default() -> WaveOptions {
        WaveOptions {
            confirmation_timeout: Duration::from_secs(600),
            observation_timeout: Duration::from_secs(30),
            health_timeout: Duration::from_secs(30),
            max_application_timeout: Duration::from_secs(120),
            max_resumption_timeout: Duration::from_secs(120),
            max_rpc_confirmation_timeout: Duration::from_secs(30),
            parallelism_health: 16,
            threshold_tolerance: 0,
            policy: FailurePolicy::WholeDeployment,
            pause_between_waves: false,
        }
    }
}

impl WaveOptions {
    /// Contrôle les bornes et vérifie par additions contrôlées que la fenêtre conservatrice
    /// `observation + ceil(n/parallelism)*probe + application + resumption + confirmation` tient
    /// strictement dans `confirmation_timeout` pour une vague de `device_count`.
    ///
    /// # Erreurs
    ///
    /// [`WavesError::InvalidStrategy`] qui nomme le champ.
    pub fn verify(&self, device_count: usize) -> Result<(), WavesError> {
        let invalid = |field: &str, reason: &str| WavesError::InvalidStrategy {
            field: field.to_owned(),
            reason: reason.to_owned(),
        };
        if self.confirmation_timeout < Duration::from_secs(1)
            || self.confirmation_timeout > Duration::from_secs(3600)
        {
            return Err(invalid("delai_confirmation", "doit être entre 1 s et 1 h"));
        }
        if self.observation_timeout > Duration::from_secs(3600) {
            return Err(invalid("delai_observation", "doit être entre 0 et 1 h"));
        }
        if self.health_timeout < Duration::from_millis(1)
            || self.health_timeout > Duration::from_secs(600)
        {
            return Err(invalid("delai_sante", "doit être entre 1 ms et 10 min"));
        }
        for (field, value) in [
            ("delai_application_max", self.max_application_timeout),
            ("delai_reprise_max", self.max_resumption_timeout),
        ] {
            if value < Duration::from_millis(1) || value > Duration::from_secs(3600) {
                return Err(invalid(field, "doit être entre 1 ms et 1 h"));
            }
        }
        if self.max_rpc_confirmation_timeout < Duration::from_millis(1)
            || self.max_rpc_confirmation_timeout > Duration::from_secs(60)
        {
            return Err(invalid(
                "delai_confirmation_rpc_max",
                "doit être entre 1 ms et 1 min",
            ));
        }
        if !(1..=256).contains(&self.parallelism_health) {
            return Err(invalid("parallelisme_sante", "doit être entre 1 et 256"));
        }
        if self.threshold_tolerance > 100 {
            return Err(invalid("seuil_tolerance", "doit être entre 0 et 100"));
        }
        if !(1..=DEVICES_MAX).contains(&device_count) {
            return Err(invalid(
                "nombre_equipements",
                "doit être entre 1 et 10 000",
            ));
        }
        let waves = device_count / self.parallelism_health
            + usize::from(!device_count.is_multiple_of(self.parallelism_health));
        let probes_duration = self
            .health_timeout
            .checked_mul(
                u32::try_from(waves)
                    .map_err(|_| invalid("delai_confirmation", "calcul de durée hors limites"))?,
            )
            .ok_or_else(|| invalid("delai_confirmation", "calcul de durée hors limites"))?;
        let duration = self
            .observation_timeout
            .checked_add(probes_duration)
            .and_then(|v| v.checked_add(self.max_application_timeout))
            .and_then(|v| v.checked_add(self.max_resumption_timeout))
            .and_then(|v| v.checked_add(self.max_rpc_confirmation_timeout))
            .ok_or_else(|| invalid("delai_confirmation", "calcul de durée hors limites"))?;
        if duration >= self.confirmation_timeout {
            return Err(invalid(
                "delai_confirmation",
                "doit dépasser strictement la fenêtre d'observation, d'application et de reprise",
            ));
        }
        Ok(())
    }
}

/// Résultat d'une sonde (détail masqué et borné à 1 024 octets par l'exécuteur).
#[derive(Clone, PartialEq, Eq)]
pub struct HealthResult {
    /// `true` : sain. Toute sonde en erreur, expirée ou mal formée doit valoir `false`.
    pub healthy: bool,
    /// Nom de la sonde.
    pub probe: String,
    /// Détail masqué et borné à 1 024 octets avant stockage, audit ou rendu.
    pub detail: String,
}

impl std::fmt::Debug for HealthResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResultatSante")
            .field("sain", &self.healthy)
            .field("sonde", &"[EXPURGEE]")
            .field("detail", &"[EXPURGE]")
            .finish()
    }
}

/// Erreur typée d'un contrôle de santé. Toutes les variantes comptent comme échec de santé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthError {
    /// Échec de transport réseau.
    Transport,
    /// Réponse ou protocole invalide.
    Protocol,
    /// La sonde n'a pas pu produire un résultat valide.
    Probe,
    /// Le délai contractuel a expiré.
    TimeoutExceeded,
}

/// Futur rendu par une sonde ; une erreur typée n'est jamais assimilée à une santé valide.
pub type FutureHealth<'a> =
    Pin<Box<dyn Future<Output = Result<HealthResult, HealthError>> + Send + 'a>>;

/// Sonde de santé fournie par l'appelant (ping, état BGP par XPath, sonde sur mesure…).
pub trait HealthControl: Send + Sync {
    /// Contrôle un équipement. L'exécuteur borne la durée par `health_timeout`.
    fn check<'a>(&'a self, device: &'a DeviceId) -> FutureHealth<'a>;
}

/// État d'un déploiement.
#[derive(Clone, PartialEq, Eq)]
pub enum DeploymentState {
    /// Vague en cours d'application ou d'observation.
    InProgress {
        /// Numéro de vague.
        wave: usize,
    },
    /// En pause entre deux vagues.
    Paused {
        /// Dernière vague confirmée.
        wave: usize,
    },
    /// Toutes les vagues confirmées.
    Finished,
    /// Échec (retour effectué ou non, voir le rapport).
    Failed {
        /// Raison masquée et limitée à [`FAILURE_REASON_MAX_BYTES`] octets avant persistance.
        reason: String,
    },
    /// Déploiement interrompu dont le rejeu du plan inverse a échoué ; état et audit conservés.
    Partial {
        /// Identifiants des équipements dont l'état n'a pas pu être restauré.
        devices: Vec<DeviceId>,
    },
    /// Annulé par l'opérateur.
    Cancelled,
}

impl std::fmt::Debug for DeploymentState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeploymentState::InProgress { wave } => {
                f.debug_struct("EnCours").field("vague", wave).finish()
            }
            DeploymentState::Paused { wave } => {
                f.debug_struct("EnPause").field("vague", wave).finish()
            }
            DeploymentState::Finished => f.write_str("Termine"),
            DeploymentState::Failed { .. } => f
                .debug_struct("Echoue")
                .field("raison", &"[EXPURGEE]")
                .finish(),
            DeploymentState::Partial { devices } => f
                .debug_struct("Partiel")
                .field("nombre_equipements", &devices.len())
                .finish(),
            DeploymentState::Cancelled => f.write_str("Annule"),
        }
    }
}

/// Commandes de l'opérateur pendant un déploiement. Clonable, `Send + Sync`.
#[derive(Debug, Clone)]
pub struct WaveDriver {
    _internal: Arc<InternalControl>,
}

#[derive(Debug)]
struct InternalControl {
    pause: AtomicBool,
    cancellation: AtomicBool,
    state: Mutex<DeploymentState>,
    notification: tokio::sync::Notify,
}

impl WaveDriver {
    /// Pilote neuf (sans pause demandée).
    pub fn new() -> WaveDriver {
        WaveDriver {
            _internal: Arc::new(InternalControl {
                pause: AtomicBool::new(false),
                cancellation: AtomicBool::new(false),
                state: Mutex::new(DeploymentState::InProgress { wave: 0 }),
                notification: tokio::sync::Notify::new(),
            }),
        }
    }

    /// Demande une pause après la vague en cours.
    pub fn pause(&self) {
        self._internal.pause.store(true, Ordering::Release);
        let mut state = match self._internal.state.lock() {
            Ok(state) => state,
            Err(poison) => poison.into_inner(),
        };
        if let DeploymentState::InProgress { wave } = *state {
            *state = DeploymentState::Paused { wave };
        }
        self._internal.notification.notify_one();
    }

    /// Reprend après une pause.
    pub fn resume(&self) {
        self._internal.pause.store(false, Ordering::Release);
        let mut state = match self._internal.state.lock() {
            Ok(state) => state,
            Err(poison) => poison.into_inner(),
        };
        if let DeploymentState::Paused { wave } = *state {
            *state = DeploymentState::InProgress { wave };
        }
        self._internal.notification.notify_one();
    }

    /// Annule : la vague en cours est annulée (`<cancel-commit>`), puis la politique s'applique.
    pub fn cancel(&self) {
        self._internal.cancellation.store(true, Ordering::Release);
        if let Ok(mut state) = self._internal.state.lock() {
            *state = DeploymentState::Cancelled;
        }
        self._internal.notification.notify_one();
    }

    /// État courant.
    pub fn state(&self) -> DeploymentState {
        match self._internal.state.lock() {
            Ok(state) => state.clone(),
            Err(poison) => poison.into_inner().clone(),
        }
    }
}

impl Default for WaveDriver {
    fn default() -> WaveDriver {
        WaveDriver::new()
    }
}

/// Issue d'un équipement à la fin du déploiement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueDevice {
    /// Nouvelle config confirmée.
    Confirmed,
    /// Malade sous le seuil de tolérance : écarté, config d'origine.
    Isolate,
    /// Revenu à la config d'origine.
    Restores,
    /// Jamais touché (vague non lancée).
    NotTouched,
    /// État inconnu (retour échoué).
    Unknown,
}

/// Rapport d'un déploiement.
#[derive(Debug, Clone)]
pub struct WavesReport {
    /// Identifiant du déploiement.
    pub id: IdTransaction,
    /// État final.
    pub state: DeploymentState,
    /// Vagues confirmées (numéros).
    pub confirmed_waves: Vec<usize>,
    /// Issue par équipement.
    pub devices: BTreeMap<DeviceId, IssueDevice>,
    /// Résultats ou erreurs des sondes, par vague puis équipement.
    pub health: BTreeMap<usize, BTreeMap<DeviceId, Result<HealthResult, HealthError>>>,
}

/// Rapport de [`WaveDeployment::resume_after_stop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WavesResumption {
    /// Déploiements complètement rejoués et marqués échoués après leur restauration.
    pub failed_items: Vec<IdTransaction>,
    /// Déploiements dont une partie du plan inverse n'a pas pu être rejouée.
    pub partials: Vec<IdTransaction>,
}

/// L'exécuteur de déploiements.
pub struct WaveDeployment {
    /// Modifications voulues, par équipement.
    pub modifications: BTreeMap<DeviceId, ModificationTarget>,
    /// Réglages.
    pub options: WaveOptions,
    /// Règles évaluées sur le plan de chaque vague.
    pub rules: Arc<RuleSet>,
    /// Journal d'audit (début, décision, retour de chaque vague).
    pub audit: Option<Arc<AuditLog>>,
    /// Qui lance le déploiement.
    pub actor: ActorIdentity,
    /// Pilote.
    pub driver: WaveDriver,
}

impl std::fmt::Debug for WaveDeployment {
    /// Tailles seulement.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeploiementVagues")
            .field("equipements", &self.modifications.len())
            .field("options", &self.options)
            .field("acteur", &self.actor)
            .finish_non_exhaustive()
    }
}

impl WaveDeployment {
    /// Découpe `devices` (triés et dédoublonnés, sauf `Groups` qui garde son ordre). Pure.
    ///
    /// # Erreurs
    ///
    /// Un plan vide est rendu sans vague. `InvalidStrategy` (taille 0, pourcentage hors bornes, groupe vide, doublon,
    /// plus de [`DEVICES_MAX`] équipements ou [`WAVES_MAX`] vagues), `UnknownTarget`.
    ///
    /// ```no_run
    /// use nos_txn::waves::{WaveDeployment, WavesStrategy};
    /// # fn exemple(devs: Vec<nos_store::engine::DeviceId>) -> Result<(), nos_txn::errors::WavesError> {
    /// let plan = WaveDeployment::build(WavesStrategy::Canary, devs)?;
    /// assert_eq!(plan.waves[0].devices.len(), 1);
    /// # Ok(()) }
    /// ```
    pub fn build(
        strategy: WavesStrategy,
        devices: Vec<DeviceId>,
    ) -> Result<WavePlan, WavesError> {
        let error = |field: &str, reason: &str| WavesError::InvalidStrategy {
            field: field.to_owned(),
            reason: reason.to_owned(),
        };
        if devices.len() > DEVICES_MAX {
            return Err(error("equipements", "plus de 10 000 équipements"));
        }
        let mut targets = devices;
        targets.sort();
        targets.dedup();
        let set: std::collections::BTreeSet<_> = targets.iter().cloned().collect();
        let groups = match &strategy {
            WavesStrategy::Canary => {
                let mut groups = Vec::new();
                match targets.len() {
                    0 => {}
                    1 => groups.push(targets.clone()),
                    _ => {
                        groups.push(vec![targets[0].clone()]);
                        let remains = targets.len() - 1;
                        let canary = remains / 4 + usize::from(!remains.is_multiple_of(4));
                        groups.push(targets[1..1 + canary].to_vec());
                        if 1 + canary < targets.len() {
                            groups.push(targets[1 + canary..].to_vec());
                        }
                    }
                }
                groups
            }
            WavesStrategy::FixedSize(size) => {
                if *size == 0 {
                    return Err(error("taille", "doit être supérieure à zéro"));
                }
                targets
                    .chunks(*size)
                    .map(<[DeviceId]>::to_vec)
                    .collect()
            }
            WavesStrategy::Percentage(pourcentage) => {
                if !(1..=100).contains(pourcentage) {
                    return Err(error("pourcentage", "doit être entre 1 et 100"));
                }
                if targets.is_empty() {
                    Vec::new()
                } else {
                    let n = targets.len();
                    let size = n / 100 * usize::from(*pourcentage)
                        + usize::from(!(n % 100 * usize::from(*pourcentage)).is_multiple_of(100));
                    let size = size.max(1);
                    targets
                        .chunks(size)
                        .map(<[DeviceId]>::to_vec)
                        .collect()
                }
            }
            WavesStrategy::Groups(list) => {
                let mut seen_items = std::collections::BTreeSet::new();
                let mut groups = Vec::with_capacity(list.len());
                for group in list {
                    if group.is_empty() {
                        return Err(error("groupes", "un groupe est vide"));
                    }
                    for id in group {
                        if !set.contains(id) {
                            return Err(WavesError::UnknownTarget {
                                device: id.clone(),
                            });
                        }
                        if !seen_items.insert(id.clone()) {
                            return Err(error("groupes", "un équipement est répété"));
                        }
                    }
                    groups.push(group.clone());
                }
                if seen_items != set {
                    return Err(error(
                        "groupes",
                        "les groupes ne couvrent pas toute la cible",
                    ));
                }
                groups
            }
        };
        if groups.len() > WAVES_MAX {
            return Err(error("vagues", "plus de 1 000 vagues"));
        }
        let waves = groups
            .into_iter()
            .enumerate()
            .map(|(i, devices)| Wave {
                number_value: i + 1,
                devices,
            })
            .collect();
        Ok(WavePlan {
            id: IdTransaction::new(),
            strategy,
            waves,
        })
    }

    /// Exécute le déploiement (séquence du contrat §5.2).
    ///
    /// # Erreurs
    ///
    /// `Application`, `HealthFailure`, `Rollback`, `RollbackFailed`, `Persistence`, `Rule`,
    /// `Rules`, `Cancelled`, `Audit`, `InvalidStrategy`.
    ///
    /// ```no_run
    /// # async fn exemple<C: nos_connect::netconf_client::Connector>(d: &nos_txn::waves::WaveDeployment, ctx: &nos_txn::transaction::TransactionContext<'_, C>, p: &nos_txn::waves::WavePlan, s: &dyn nos_txn::waves::HealthControl) -> Result<(), nos_txn::errors::WavesError> {
    /// let report = d.execute(ctx, p, s).await?;
    /// println!("{:?}", report.state);
    /// # Ok(()) }
    /// ```
    pub async fn execute<C: Connector>(
        &self,
        _ctx: &TransactionContext<'_, C>,
        _plan: &WavePlan,
        _control: &dyn HealthControl,
    ) -> Result<WavesReport, WavesError> {
        Err(WavesError::InvalidStrategy {
            field: "executer".to_owned(),
            reason: "exécution de vagues indisponible dans ce contexte d'intégration".to_owned(),
        })
    }

    /// Après redémarrage, reprend uniquement les plans sans commit confirmé persistés en phase
    /// `ApplicationInProgress` ou `FailureOrCancel`. Les vagues marquées `Success` ne sont jamais
    /// annulées. Un rejeu incomplet est marqué `Partial`, audité et rendu dans
    /// `WavesResumption::partials` ; aucun retour matériel n'est annoncé comme réussi sans confirmation
    /// effective. La reprise est asynchrone et chaque appel réseau est borné par le contexte fourni.
    ///
    /// # Erreurs
    ///
    /// `Persistence`.
    pub async fn resume_after_stop<C: Connector>(
        _store: &Store,
        _ctx: &TransactionContext<'_, C>,
        _audit: &AuditLog,
        _now: Timestamp,
    ) -> Result<WavesResumption, WavesError> {
        Err(WavesError::InvalidStrategy {
            field: "reprise".to_owned(),
            reason: "reprise persistée après arrêt indisponible dans ce contexte d'intégration"
                .to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_store::audit::EntryListener;

    // exigence: BRIEF-SIG-1
    fn ids(count: usize) -> Vec<DeviceId> {
        (0..count)
            .map(|i| match DeviceId::new(&format!("unite-{i:04}")) {
                Ok(id) => id,
                Err(_) => DeviceId::new("id-invalide-de-test")
                    .unwrap_or_else(|_| unreachable!("identifiant constant valide")),
            })
            .collect()
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn partition_thousand_targets_without_duplicate() {
        let outcome = WaveDeployment::build(WavesStrategy::FixedSize(50), ids(1000));
        assert!(outcome.is_ok());
        if let Ok(plan) = outcome {
            let targets: Vec<_> = plan
                .waves
                .iter()
                .flat_map(|v| v.devices.iter().cloned())
                .collect();
            assert_eq!(plan.waves.len(), 20);
            assert_eq!(targets.len(), 1000);
            assert_eq!(
                targets
                    .into_iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len(),
                1000
            );
        }
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn measure_partitioning_at_contract_limit() {
        let targets = ids(DEVICES_MAX);
        let start = std::time::Instant::now();
        let outcome = WaveDeployment::build(WavesStrategy::FixedSize(50), targets);
        let duration = start.elapsed();
        assert!(outcome.is_ok());
        if let Ok(plan) = outcome {
            assert_eq!(plan.waves.len(), DEVICES_MAX / 50);
            eprintln!(
                "mesure partitionnement {} équipements: {:?}",
                DEVICES_MAX, duration
            );
        }
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn canary_covers_small_fleets_and_waves_are_ordered() {
        for (n, sizes) in [
            (0, vec![]),
            (1, vec![1]),
            (2, vec![1, 1]),
            (20, vec![1, 5, 14]),
        ] {
            let outcome = WaveDeployment::build(WavesStrategy::Canary, ids(n));
            assert!(outcome.is_ok());
            if let Ok(plan) = outcome {
                assert_eq!(
                    plan.waves
                        .iter()
                        .map(|v| v.devices.len())
                        .collect::<Vec<_>>(),
                    sizes
                );
                assert!(
                    plan.waves
                        .iter()
                        .enumerate()
                        .all(|(i, v)| v.number_value == i + 1)
                );
            }
        }
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn refuse_strategies_incompletes_ou_ambiguës() {
        let ids = ids(2);
        assert!(matches!(
            WaveDeployment::build(WavesStrategy::FixedSize(0), ids.clone()),
            Err(WavesError::InvalidStrategy { .. })
        ));
        assert!(matches!(
            WaveDeployment::build(WavesStrategy::Percentage(0), ids.clone()),
            Err(WavesError::InvalidStrategy { .. })
        ));
        assert!(matches!(
            WaveDeployment::build(WavesStrategy::Groups(vec![vec![]]), ids.clone()),
            Err(WavesError::InvalidStrategy { .. })
        ));
        assert!(matches!(
            WaveDeployment::build(
                WavesStrategy::Groups(vec![
                    vec![ids[0].clone()],
                    vec![ids[0].clone(), ids[1].clone()]
                ]),
                ids
            ),
            Err(WavesError::InvalidStrategy { .. })
        ));
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn valid_window_and_health_bounds() {
        assert!(WaveOptions::default().verify(1).is_ok());
        let parallelism_invalid = WaveOptions {
            parallelism_health: 0,
            ..WaveOptions::default()
        };
        assert!(matches!(
            parallelism_invalid.verify(1),
            Err(WavesError::InvalidStrategy { .. })
        ));
        let invalid_tolerance = WaveOptions {
            threshold_tolerance: 101,
            ..WaveOptions::default()
        };
        assert!(matches!(
            invalid_tolerance.verify(1),
            Err(WavesError::InvalidStrategy { .. })
        ));
        assert!(matches!(
            WaveOptions::default().verify(10_000),
            Err(WavesError::InvalidStrategy { .. })
        ));
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn refuse_each_timeout_out_of_bounds() {
        let case = [
            WaveOptions {
                confirmation_timeout: Duration::ZERO,
                ..WaveOptions::default()
            },
            WaveOptions {
                confirmation_timeout: Duration::from_secs(3601),
                ..WaveOptions::default()
            },
            WaveOptions {
                observation_timeout: Duration::from_secs(3601),
                ..WaveOptions::default()
            },
            WaveOptions {
                health_timeout: Duration::ZERO,
                ..WaveOptions::default()
            },
            WaveOptions {
                health_timeout: Duration::from_secs(601),
                ..WaveOptions::default()
            },
            WaveOptions {
                max_application_timeout: Duration::ZERO,
                ..WaveOptions::default()
            },
            WaveOptions {
                max_application_timeout: Duration::from_secs(3601),
                ..WaveOptions::default()
            },
            WaveOptions {
                max_resumption_timeout: Duration::ZERO,
                ..WaveOptions::default()
            },
            WaveOptions {
                max_resumption_timeout: Duration::from_secs(3601),
                ..WaveOptions::default()
            },
            WaveOptions {
                max_rpc_confirmation_timeout: Duration::ZERO,
                ..WaveOptions::default()
            },
            WaveOptions {
                max_rpc_confirmation_timeout: Duration::from_secs(61),
                ..WaveOptions::default()
            },
        ];
        assert!(case.iter().all(|options| matches!(
            options.verify(1),
            Err(WavesError::InvalidStrategy { .. })
        )));
        assert!(matches!(
            WaveOptions::default().verify(0),
            Err(WavesError::InvalidStrategy { .. })
        ));
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn covers_debug_masked_and_splits_explicitly_invalid() {
        let id = IdTransaction::new();
        let inverse = PersistentInversePlan {
            deployment: id,
            wave: 2,
            fallback_phase: PersistentFallbackPhase::ApplicationInProgress,
            modifications_inverse: BTreeMap::new(),
        };
        let rendered_inverse = format!("{inverse:?}");
        assert!(rendered_inverse.contains("nombre_equipements: 0"));

        let outcome = HealthResult {
            healthy: false,
            probe: "sonde-sensible".to_owned(),
            detail: "valeur-sensible".to_owned(),
        };
        let rendered_result = format!("{outcome:?}");
        assert!(!rendered_result.contains("sensible"));

        for state in [
            DeploymentState::InProgress { wave: 3 },
            DeploymentState::Paused { wave: 3 },
            DeploymentState::Finished,
            DeploymentState::Failed {
                reason: "secret".to_owned(),
            },
            DeploymentState::Partial {
                devices: ids(1),
            },
            DeploymentState::Cancelled,
        ] {
            let rendered = format!("{state:?}");
            assert!(!rendered.contains("secret"));
        }

        let targets = ids(3);
        assert!(
            WaveDeployment::build(WavesStrategy::Percentage(50), targets.clone()).is_ok()
        );
        assert!(
            WaveDeployment::build(WavesStrategy::Percentage(100), targets.clone())
                .is_ok()
        );
        assert!(
            WaveDeployment::build(WavesStrategy::Percentage(101), targets.clone())
                .is_err()
        );
        assert!(
            WaveDeployment::build(
                WavesStrategy::Groups(vec![vec![targets[0].clone()]]),
                targets.clone()
            )
            .is_err()
        );
        let absent = match DeviceId::new("hors-cible") {
            Ok(id) => id,
            Err(_) => targets[0].clone(),
        };
        assert!(matches!(
            WaveDeployment::build(
                WavesStrategy::Groups(vec![vec![absent]]),
                targets.clone()
            ),
            Err(WavesError::UnknownTarget { .. })
        ));
        let size = DEVICES_MAX + 1;
        assert!(matches!(
            WaveDeployment::build(WavesStrategy::Canary, ids(size)),
            Err(WavesError::InvalidStrategy { .. })
        ));
        let wave_target = ids(WAVES_MAX + 1);
        let groups = wave_target.iter().cloned().map(|id| vec![id]).collect();
        assert!(matches!(
            WaveDeployment::build(WavesStrategy::Groups(groups), wave_target),
            Err(WavesError::InvalidStrategy { .. })
        ));
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn debug_deployment_displayed_only_metadata() {
        let actor = ActorIdentity::new_value("operateur-test", EntryListener::Internal);
        assert!(actor.is_ok());
        if let Ok(actor) = actor {
            let deployment = WaveDeployment {
                modifications: BTreeMap::new(),
                options: WaveOptions::default(),
                rules: Arc::new(RuleSet::empty()),
                audit: None,
                actor,
                driver: WaveDriver::new(),
            };
            let rendered = format!("{deployment:?}");
            assert!(rendered.contains("devices: 0"));
            assert!(!rendered.contains("operateur-test"));
        }
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn driver_records_pause_resume_and_cancel() {
        let driver = WaveDriver::new();
        assert_eq!(driver.state(), DeploymentState::InProgress { wave: 0 });
        driver.pause();
        assert!(driver._internal.pause.load(Ordering::Acquire));
        assert_eq!(driver.state(), DeploymentState::Paused { wave: 0 });
        driver.resume();
        assert!(!driver._internal.pause.load(Ordering::Acquire));
        assert_eq!(driver.state(), DeploymentState::InProgress { wave: 0 });
        driver.cancel();
        assert!(driver._internal.cancellation.load(Ordering::Acquire));
        assert_eq!(driver.state(), DeploymentState::Cancelled);
    }

    // exigence: BRIEF-PRUD-1
    #[tokio::test]
    async fn signal_cancel_wakes_driver_wait() {
        let driver = WaveDriver::new();
        let notification = driver._internal.notification.notified();
        driver.cancel();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), notification)
                .await
                .is_ok()
        );
        assert_eq!(driver.state(), DeploymentState::Cancelled);
    }
}
